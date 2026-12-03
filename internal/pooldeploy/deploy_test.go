package pooldeploy

import (
	"strings"
	"testing"
)

func TestDeploymentCapabilityMatchesPlatformSafety(t *testing.T) {
	for _, tc := range []struct {
		kind      Kind
		supported bool
	}{{Cloudflare, true}, {Deno, true}, {Netlify, true}, {Vercel, true}} {
		c, err := CapabilityFor(tc.kind)
		if err != nil || c.Supported != tc.supported {
			t.Fatalf("%s capability = %#v, %v", tc.kind, c, err)
		}
	}
}

func TestRegistrationRequiresAuthenticatedExactHTTPSOrigins(t *testing.T) {
	token := strings.Repeat("x", 32)
	if err := ValidateRegistration("https://relay.example.net/relay", []string{"https://api.example.com"}, token); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		endpoint string
		origins  []string
		token    string
	}{
		{"http://relay.example.net", []string{"https://api.example.com"}, token},
		{"https://user@relay.example.net", []string{"https://api.example.com"}, token},
		{"https://relay.example.net?token=secret", []string{"https://api.example.com"}, token},
		{"https://relay.example.net", []string{"https://*.example.com"}, token},
		{"https://relay.example.net", []string{"https://api.example.com/path"}, token},
		{"https://relay.example.net", []string{"https://api.example.com"}, "short"},
	} {
		if err := ValidateRegistration(tc.endpoint, tc.origins, tc.token); err == nil {
			t.Errorf("accepted unsafe registration: %#v", tc)
		}
	}
}

func TestTemplateRequirementsNameConfinementAndAuth(t *testing.T) {
	got := TemplateRequirements()
	for _, requirement := range []string{"X-Magpie-Relay-Token", "exact allowlist", "loopback, private, link-local", "redirects", "DNS rebinding"} {
		if !strings.Contains(got, requirement) {
			t.Errorf("template requirements omit %q", requirement)
		}
	}
}

func TestDeployedNodeRelayPinsDNSAndNeverFollowsRedirects(t *testing.T) {
	for _, requirement := range []string{
		"x-magpie-relay-token", "crypto.timingSafeEqual", "lookup: pinnedLookup",
		"dns.lookup(host, { all: true", "records.some(x => !publicIP(x.address))",
		"servername: target.hostname", "upstream redirects are not followed",
		"target.origin !== origin", "x-forwarded-for", "proxy-authorization",
		"x-magpie-relay-error", "!== 304",
		"x-real-ip", "via", "cdn-loop", "true-client-ip", "cf-", "x-vercel-",
	} {
		if !strings.Contains(nodeRelay, requirement) {
			t.Errorf("deployed relay source omits %q", requirement)
		}
	}
	if got := strings.Count(nodeRelay, "x-magpie-relay-error"); got < 3 {
		t.Errorf("deployed relay x-magpie-relay-error occurrences = %d, want at least 3 (relayError, buffered 413, buffered 502)", got)
	}
}

func TestVendorErrorTextSurfacesCloudflareMessage(t *testing.T) {
	body := strings.NewReader(`{"success":false,"errors":[{"code":10021,"message":"Unrecognized Content-Type: application/octet-stream"}],"result":null}`)
	got := vendorErrorText(body)
	if got != "Unrecognized Content-Type: application/octet-stream" {
		t.Fatalf("vendor error text = %q", got)
	}
	if got := vendorErrorText(strings.NewReader("not json")); got != "" {
		t.Fatalf("non-json error leaked: %q", got)
	}
}
