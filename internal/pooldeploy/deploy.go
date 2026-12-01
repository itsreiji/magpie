// Package pooldeploy deploys authenticated, origin-confined provider relays.
package pooldeploy

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Kind string

const (
	Cloudflare Kind = "cloudflare"
	Deno       Kind = "deno"
	Netlify    Kind = "netlify"
	Vercel     Kind = "vercel"
)

var ErrUnsupported = errors.New("hosted relay deployment is unsupported")

type Request struct {
	Name       string
	Project    string
	Token      string
	RelayToken string
	AccountID  string
	OrgDomain  string
	Origins    []string
}

type Result struct {
	Name     string
	Endpoint string
	Token    string
}

type Capability struct {
	Kind      Kind
	Supported bool
	Reason    string
	Manual    string
}

func CapabilityFor(kind Kind) (Capability, error) {
	switch kind {
	case Cloudflare:
		return Capability{Kind: kind, Supported: true, Manual: "Cloudflare Workers blocks private/loopback destinations in fetch and accepts HTTPS hostnames only; the deployed Worker is restricted to your exact origin allowlist."}, nil
	case Deno:
		return Capability{Kind: kind, Supported: true, Manual: "Deno Deploy sunsets in April 2027; its apps are expected to stop serving then."}, nil
	case Netlify:
		return Capability{Kind: kind, Supported: true, Manual: "Netlify Functions buffer responses; streaming responses are not supported."}, nil
	case Vercel:
		return Capability{Kind: kind, Supported: true}, nil
	default:
		return Capability{}, fmt.Errorf("unknown relay platform %q", kind)
	}
}

type deployClient struct {
	client *http.Client
	waitFn func(context.Context) error
}

var deploymentClient = &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}}

func newRelayToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func validRemoteID(s string) bool {
	if s == "" || len(s) > 63 || !asciiAlphaNum(s[0]) || !asciiAlphaNum(s[len(s)-1]) {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func asciiAlphaNum(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
}

func validSlug(s string) bool {
	if !validRemoteID(s) || strings.Contains(s, "_") || s != strings.ToLower(s) {
		return false
	}
	return true
}

func validOrigins(origins []string) error {
	if len(origins) == 0 || len(origins) > 128 {
		return errors.New("provide between 1 and 128 exact HTTPS provider origins")
	}
	seen := map[string]bool{}
	for _, origin := range origins {
		u, err := url.Parse(origin)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || strings.ContainsAny(u.Hostname(), "*%") {
			return fmt.Errorf("allowed origin %q must be a canonical HTTPS origin", origin)
		}
		host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		port := u.Port()
		if port == "443" {
			port = ""
		}
		if port != "" {
			host = net.JoinHostPort(host, port)
		} else if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		canonical := "https://" + host
		if origin != canonical || strings.HasSuffix(strings.ToLower(host), ".local") || strings.HasSuffix(strings.ToLower(host), ".localhost") || strings.HasSuffix(strings.ToLower(host), ".internal") {
			return fmt.Errorf("allowed origin %q must be a public canonical HTTPS origin", origin)
		}
		if ip := net.ParseIP(u.Hostname()); ip != nil && !publicIP(ip) {
			return fmt.Errorf("allowed origin %q must not be a private or literal IP address", origin)
		}
		if seen[origin] {
			return fmt.Errorf("duplicate allowed origin %q", origin)
		}
		seen[origin] = true
	}
	return nil
}

func publicIP(ip net.IP) bool {
	ip = ip.To16()
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		n := binary.BigEndian.Uint32(v4)
		return n>>24 != 0 && n>>24 != 10 && n>>24 != 127 && n>>16 != 0xa9fe && n>>20 != 0xac1 && n>>16 != 0xc0a8 && n>>16 != 0xc000 && n>>16 != 0xc612 && n>>16 != 0xc633 && n>>16 != 0xcb00 && n>>28 != 0xe && n>>28 != 0xf && n>>22 != 0x191
	}
	return ip[0]&0xfe != 0xfc && ip[0] != 0xfe && ip[0] != 0xff && !(ip[0] == 0x20 && ip[1] == 0x01 && (ip[2] == 0x0d && ip[3] == 0xb8 || ip[2] == 0x00 && ip[3] <= 0x02 || ip[2] == 0x00 && ip[3] == 0x00))
}

func deploy(ctx context.Context, kind Kind, in Request) (Result, error) {
	capability, err := CapabilityFor(kind)
	if err != nil {
		return Result{}, err
	}
	if !capability.Supported {
		return Result{}, fmt.Errorf("%w: %s", ErrUnsupported, kind)
	}
	if in.Token == "" {
		return Result{}, errors.New("provider deployment token is required")
	}
	if len(in.Origins) > 0 || (kind != Cloudflare && kind != Vercel) {
		if err := validOrigins(in.Origins); err != nil {
			return Result{}, err
		}
	}
	name := strings.ToLower(strings.TrimSpace(in.Name))
	project := strings.ToLower(strings.TrimSpace(in.Project))
	if project == "" {
		project = name
	}
	if !validSlug(project) {
		return Result{}, errors.New("deployment name must contain lowercase letters, numbers, and hyphens")
	}
	secret := strings.TrimSpace(in.RelayToken)
	if secret == "" {
		secret, err = newRelayToken()
		if err != nil {
			return Result{}, errors.New("could not generate relay credential")
		}
	} else if len(secret) < 32 || len(secret) > 4096 {
		return Result{}, errors.New("existing relay credential is invalid")
	}
	client := deployClient{client: deploymentClient}
	var endpoint string
	switch kind {
	case Vercel:
		endpoint, err = client.vercel(ctx, in, project, secret)
	case Netlify:
		endpoint, err = client.netlify(ctx, in, project, secret)
	case Deno:
		endpoint, err = client.deno(ctx, in, project, secret)
	case Cloudflare:
		endpoint, err = client.cloudflare(ctx, in, project, secret)
	default:
		return Result{}, fmt.Errorf("unknown relay platform %q", kind)
	}
	if err != nil {
		return Result{}, err
	}
	if err := ValidateRelayRegistration(string(kind), endpoint, in.Origins, secret); err != nil {
		return Result{}, fmt.Errorf("deployment returned an invalid relay endpoint: %w", err)
	}
	if err := verifyRelay(ctx, client.client, kind, endpoint, secret); err != nil {
		return Result{}, err
	}
	if name == "" {
		name = project
	}
	return Result{Name: name, Endpoint: endpoint, Token: secret}, nil
}

func verifyRelay(ctx context.Context, client *http.Client, kind Kind, endpoint, token string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, endpoint, nil)
	if err != nil {
		return errors.New("relay health request could not be constructed")
	}
	if kind == Cloudflare || kind == Vercel {
		req.Header.Set("x-relay-auth", token)
	} else {
		req.Header.Set("X-Magpie-Relay-Token", token)
	}
	req.Header.Set("User-Agent", "Magpie-ProxyPool/1")
	res, err := client.Do(req)
	if err != nil {
		return errors.New("deployed relay failed its authenticated health check")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusNoContent && !((kind == Cloudflare || kind == Vercel) && res.StatusCode == http.StatusBadRequest) {
		return fmt.Errorf("deployed relay authenticated health check returned HTTP %d", res.StatusCode)
	}
	return nil
}

func (d deployClient) api(ctx context.Context, stage, method, endpoint, token, contentType string, body io.Reader, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return fmt.Errorf("%s: request could not be constructed", stage)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", "Magpie-ProxyPool/1")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	res, err := d.client.Do(req)
	if err != nil {
		return fmt.Errorf("%s: provider API request failed", stage)
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		// Vendors explain a refusal in their JSON body (Cloudflare:
		// {"errors":[{"code":...,"message":"..."}]}). Surface that message,
		// never a credential, so a 400 is diagnosable instead of opaque.
		detail := vendorErrorText(io.LimitReader(res.Body, 64<<10))
		if detail != "" {
			return fmt.Errorf("%s: provider API returned HTTP %d: %s", stage, res.StatusCode, detail)
		}
		return fmt.Errorf("%s: provider API returned HTTP %d", stage, res.StatusCode)
	}
	if out == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
		return nil
	}
	dec := json.NewDecoder(io.LimitReader(res.Body, 1<<20))
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("%s: provider response was invalid", stage)
	}
	return nil
}

func jsonBody(v any) io.Reader {
	b, _ := json.Marshal(v)
	return strings.NewReader(string(b))
}

// vendorErrorText reads a vendor error body and returns its message list,
// trimmed to a short single line, or "" when it is not the expected shape.
func vendorErrorText(r io.Reader) string {
	var v struct {
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	data, err := io.ReadAll(r)
	if err != nil || len(data) == 0 {
		return ""
	}
	if json.Unmarshal(data, &v) != nil {
		return ""
	}
	var parts []string
	for _, e := range v.Errors {
		if m := strings.TrimSpace(e.Message); m != "" {
			parts = append(parts, m)
		}
	}
	if len(parts) == 0 {
		for _, m := range []string{v.Error, v.Message} {
			if s := strings.TrimSpace(m); s != "" {
				parts = append(parts, s)
			}
		}
	}
	text := strings.Join(parts, "; ")
	if len(text) > 240 {
		text = text[:240] + "…"
	}
	return text
}

func wait(ctx context.Context) error {
	t := time.NewTimer(2 * time.Second)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (d deployClient) wait(ctx context.Context) error {
	if d.waitFn != nil {
		return d.waitFn(ctx)
	}
	return wait(ctx)
}

// Deploy provisions a relay and returns its endpoint plus a separate
// write-only runtime token. Provider credentials are never retained.
func Deploy(ctx context.Context, kind Kind, in Request) (Result, error) {
	return deploy(ctx, kind, in)
}

// DeriveOrigins turns configured provider base URLs into a canonical exact
// HTTPS origin allowlist. Only public HTTPS origins are accepted, so the
// generated relay can never be pointed at a local or private destination.
func DeriveOrigins(urls []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, raw := range urls {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
			continue
		}
		host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		port := u.Port()
		if port == "443" {
			port = ""
		}
		if port != "" {
			host = net.JoinHostPort(host, port)
		} else if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		origin := "https://" + host
		if ip := net.ParseIP(u.Hostname()); ip != nil && !publicIP(ip) {
			continue
		}
		if seen[origin] {
			continue
		}
		seen[origin] = true
		out = append(out, origin)
	}
	if err := validOrigins(out); err != nil {
		return nil, err
	}
	return out, nil
}

// ValidateRegistration verifies an HTTPS endpoint and exact-origin allowlist.
func ValidateRegistration(endpoint string, allowedOrigins []string, token string) error {
	return ValidateRelayRegistration("", endpoint, allowedOrigins, token)
}

// ValidateRelayRegistration verifies an HTTPS relay endpoint and token, and
// validates allowedOrigins when provided (optional for cloudflare/vercel).
func ValidateRelayRegistration(kind, endpoint string, allowedOrigins []string, token string) error {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("relay endpoint must be an HTTPS URL without credentials, query, or fragment")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if ip := net.ParseIP(host); ip != nil || host == "localhost" || !strings.Contains(host, ".") {
		return errors.New("relay endpoint must use a public DNS hostname")
	}
	if len(token) < 32 || len(token) > 4096 {
		return errors.New("relay token must contain at least 32 characters")
	}
	if len(allowedOrigins) == 0 && (kind == string(Cloudflare) || kind == string(Vercel)) {
		return nil
	}
	return validOrigins(allowedOrigins)
}

func TemplateRequirements() string {
	return `A compatible relay authenticates X-Magpie-Relay-Token before reading or forwarding a body; accepts only canonical HTTPS origins from a fixed exact allowlist; accepts only a relative escaped path/query; rejects redirects; resolves and blocks loopback, private, link-local, multicast, and reserved IPs at connection time (including DNS rebinding); strips relay, hop-by-hop, forwarding, proxy-auth, and inbound control headers; and never returns relay credentials. Magpie managed adapters use this generated relay on Vercel, Deno, Netlify and Cloudflare Workers; the Cloudflare variant relies on Workers' platform fetch restrictions and an exact origin allowlist rather than local pinned-IP TLS.`
}
