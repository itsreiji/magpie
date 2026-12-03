package pooldeploy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

const vercelAPI = "https://api.vercel.com"

const vercelPollLimit = 40

// vercelEdgeRelay matches OmniRoute's Vercel Edge Function relay using
// x-relay-auth (read from process.env.MAGPIE_RELAY_TOKEN), resolveRelayTarget,
// and isPrivateHostname.
const vercelEdgeRelay = `export const config = { runtime: "edge" };

const encoder = new TextEncoder();
function safeEqual(a, b) {
  if (!a || !b) return false;
  const x = encoder.encode(String(a));
  const y = encoder.encode(String(b));
  if (x.byteLength !== y.byteLength) return false;
  if (typeof crypto !== "undefined" && crypto.subtle && typeof crypto.subtle.timingSafeEqual === "function") {
    return crypto.subtle.timingSafeEqual(x, y);
  }
  let diff = 0;
  for (let i = 0; i < x.byteLength; i++) {
    diff |= x[i] ^ y[i];
  }
  return diff === 0;
}

function resolveRelayTarget(target, relayPath) {
  let targetUrl;
  try { targetUrl = new URL(target); } catch { return { ok: false, status: 400, reason: "invalid x-relay-target" }; }
  if (typeof relayPath !== "string" || relayPath.indexOf("@") !== -1 || relayPath.indexOf("\\") !== -1 || relayPath.charAt(0) !== "/" || relayPath.startsWith("//") || /[\u0000-\u001f\u007f#]/.test(relayPath)) {
    return { ok: false, status: 403, reason: "forbidden x-relay-path" };
  }
  const basePath = targetUrl.pathname.replace(/\/+$/, "");
  let finalUrl;
  try { finalUrl = new URL((basePath + relayPath) || "/", targetUrl.origin); } catch { return { ok: false, status: 403, reason: "forbidden x-relay-path" }; }
  if (finalUrl.origin !== targetUrl.origin || finalUrl.hostname !== targetUrl.hostname || finalUrl.protocol !== targetUrl.protocol || finalUrl.port !== targetUrl.port || finalUrl.username || finalUrl.password) {
    return { ok: false, status: 403, reason: "forbidden x-relay-path (host mismatch)" };
  }
  return { ok: true, url: finalUrl.toString() };
}

function isPrivateHostname(hostname) {
  if (!hostname) return true;
  let h = String(hostname).trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (h.length > 1 && h.endsWith(".")) h = h.slice(0, -1);
  if (!h || h === "localhost" || h === "0.0.0.0" || h === "127.0.0.1" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal") || h.startsWith("::")) return true;
  const v4 = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) {
    const a = Number(v4[1]), b = Number(v4[2]), c = Number(v4[3]), d = Number(v4[4]);
    if (a > 255 || b > 255 || c > 255 || d > 255) return true;
    return (
      a === 0 ||
      a === 10 ||
      (a === 100 && b >= 64 && b <= 127) ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 0 && c === 0) ||
      (a === 192 && b === 0 && c === 2) ||
      (a === 192 && b === 88 && c === 99) ||
      (a === 192 && b === 168) ||
      (a === 198 && (b === 18 || b === 19)) ||
      (a === 198 && b === 51 && c === 100) ||
      (a === 203 && b === 0 && c === 113) ||
      a >= 224
    );
  }
  if (h.includes(":")) {
    return (
      h === "::" ||
      h === "::1" ||
      h.startsWith("::ffff:") ||
      h.startsWith("64:ff9b:") ||
      h.startsWith("100:") ||
      h.startsWith("0100:") ||
      h.startsWith("2001::") ||
      h.startsWith("2001:0:") ||
      h.startsWith("2001:0000:") ||
      h.startsWith("2001:2:") ||
      h.startsWith("2001:db8:") ||
      h.startsWith("2001:0db8:") ||
      h.startsWith("2002:") ||
      h.startsWith("fc") ||
      h.startsWith("fd") ||
      /^fe[89ab]/.test(h) ||
      h.startsWith("ff")
    );
  }
  return false;
}

const HOP_BY_HOP_HEADERS = [
  "host", "connection", "content-length", "keep-alive", "proxy-connection",
  "proxy-authenticate", "proxy-authorization", "transfer-encoding", "te", "trailer", "upgrade",
];

function stripConnectionListedHeaders(headers) {
  const conn = headers.get("connection");
  if (!conn) return;
  for (const part of conn.split(",")) {
    const name = part.trim().toLowerCase();
    if (name) headers.delete(name);
  }
}

function cleanRequestHeaders(srcHeaders) {
  const headers = new Headers(srcHeaders);
  stripConnectionListedHeaders(headers);
  for (const h of HOP_BY_HOP_HEADERS) headers.delete(h);
  for (const h of ["forwarded", "x-real-ip", "via", "cdn-loop", "true-client-ip"]) headers.delete(h);
  for (const key of Array.from(headers.keys())) {
    const k = key.toLowerCase();
    if (
      k.startsWith("x-relay-") ||
      k.startsWith("x-magpie-relay-") ||
      k.startsWith("x-forwarded-") ||
      k.startsWith("cf-") ||
      k.startsWith("x-vercel-")
    ) {
      headers.delete(key);
    }
  }
  return headers;
}

function cleanResponseHeaders(srcHeaders) {
  const headers = new Headers(srcHeaders);
  stripConnectionListedHeaders(headers);
  for (const h of HOP_BY_HOP_HEADERS) headers.delete(h);
  headers.delete("content-encoding");
  headers.delete("content-length");
  for (const key of Array.from(headers.keys())) {
    const k = key.toLowerCase();
    if (
      k.startsWith("cf-") ||
      k.startsWith("x-vercel-") ||
      k.startsWith("x-relay-") ||
      k.startsWith("x-magpie-relay-")
    ) {
      headers.delete(key);
    }
  }
  return headers;
}

export default async function handler(req) {
  const auth = req.headers.get("x-relay-auth");
  const expected = typeof process !== "undefined" && process.env ? process.env.MAGPIE_RELAY_TOKEN : "";
  if (!safeEqual(auth, expected)) return new Response("Unauthorized", { status: 401 });
  if (req.method === "HEAD" && !req.headers.get("x-relay-target")) {
    return new Response(null, { status: 204, headers: { "cache-control": "no-store" } });
  }
  const target = req.headers.get("x-relay-target");
  if (!target) return new Response("missing x-relay-target", { status: 400 });
  let targetUrl;
  try { targetUrl = new URL(target); } catch { return new Response("invalid x-relay-target", { status: 400 }); }
  if (targetUrl.protocol !== "http:" && targetUrl.protocol !== "https:") {
    return new Response("forbidden x-relay-target protocol", { status: 403 });
  }
  if (targetUrl.username || targetUrl.password) {
    return new Response("forbidden x-relay-target (embedded credentials)", { status: 403 });
  }
  if (isPrivateHostname(targetUrl.hostname)) {
    return new Response("forbidden x-relay-target (private/loopback host)", { status: 403 });
  }
  const relayPath = req.headers.get("x-relay-path") || "/";
  const resolved = resolveRelayTarget(target, relayPath);
  if (!resolved.ok) return new Response(resolved.reason, { status: resolved.status });
  const headers = cleanRequestHeaders(req.headers);
  const init = { method: req.method, headers, redirect: "manual" };
  if (req.method !== "GET" && req.method !== "HEAD") {
    init.body = req.body;
    init.duplex = "half";
  }
  try {
    const upstream = await fetch(resolved.url, init);
    if (upstream.status === 304) {
      return new Response(null, { status: 304, headers: cleanResponseHeaders(upstream.headers) });
    }
    if (upstream.status >= 300 && upstream.status < 400 && upstream.status !== 304) {
      if (upstream.body && typeof upstream.body.cancel === "function") {
        upstream.body.cancel().catch(() => {});
      }
      return new Response(JSON.stringify({ error: "upstream redirects are not followed by the relay" }), {
        status: 502,
        headers: { "content-type": "application/json", "x-magpie-relay-error": "1" },
      });
    }
    const respHeaders = cleanResponseHeaders(upstream.headers);
    const body = (upstream.status === 204 || upstream.status === 304 || req.method === "HEAD") ? null : upstream.body;
    return new Response(body, { status: upstream.status, headers: respHeaders });
  } catch (error) {
    return new Response(JSON.stringify({ error: error && error.message ? error.message : "relay error" }), {
      status: 502,
      headers: { "content-type": "application/json", "x-magpie-relay-error": "1" },
    });
  }
}
`

func (d deployClient) vercel(ctx context.Context, in Request, slug, secret string) (string, error) {
	if !validRemoteID(slug) {
		return "", errors.New("Vercel project slug is invalid")
	}
	if in.AccountID != "" && !validRemoteID(in.AccountID) {
		return "", errors.New("Vercel account ID is invalid")
	}
	if len(secret) < 32 || len(secret) > 4096 {
		return "", errors.New("relay token must contain at least 32 characters")
	}
	if err := ValidateRelayRegistration(string(Vercel), "https://relay.example.net", in.Origins, secret); err != nil {
		return "", fmt.Errorf("invalid relay configuration: %w", err)
	}

	teamQuery := ""
	if in.AccountID != "" {
		teamQuery = "?teamId=" + url.QueryEscape(in.AccountID)
	}

	var project struct {
		ID string `json:"id"`
	}
	if err := d.api(ctx, "create project", "POST", vercelAPI+"/v11/projects"+teamQuery, in.Token, "application/json", jsonBody(map[string]any{
		"name":      slug,
		"framework": nil,
	}), &project); err != nil {
		// If the project already exists on Vercel, resolve its ID so redeploying
		// by project name succeeds just like OmniRoute and 9Router.
		if lookupErr := d.api(ctx, "lookup project", "GET", vercelAPI+"/v9/projects/"+url.PathEscape(slug)+teamQuery, in.Token, "", nil, &project); lookupErr != nil {
			return "", err
		}
	}
	if !validRemoteID(project.ID) || !strings.HasPrefix(project.ID, "prj_") {
		return "", errors.New("Vercel returned an invalid project ID")
	}

	// Disable Vercel Deployment Protection (SSO) so the relay endpoint is
	// publicly reachable without a 302 redirect to vercel.com/sso-api,
	// matching OmniRoute and 9Router.
	patchURL := vercelAPI + "/v9/projects/" + url.PathEscape(project.ID) + teamQuery
	if err := d.api(ctx, "disable Vercel SSO protection", "PATCH", patchURL, in.Token, "application/json", jsonBody(map[string]any{
		"ssoProtection": nil,
	}), nil); err != nil {
		return "", err
	}

	envSep := "?upsert=true"
	if in.AccountID != "" {
		envSep = "?upsert=true&teamId=" + url.QueryEscape(in.AccountID)
	}
	envURL := vercelAPI + "/v10/projects/" + url.PathEscape(project.ID) + "/env" + envSep
	if err := d.api(ctx, "set relay secret", "POST", envURL, in.Token, "application/json", jsonBody([]any{map[string]any{
		"key":    "MAGPIE_RELAY_TOKEN",
		"value":  secret,
		"type":   "encrypted",
		"target": []string{"production"},
	}}), nil); err != nil {
		return "", err
	}

	artifact := vercelEdgeRelay
	pkgJSON, _ := json.Marshal(map[string]string{"name": slug, "version": "1.0.0"})
	vercelJSON, _ := json.Marshal(map[string]any{
		"rewrites": []map[string]string{{"source": "/(.*)", "destination": "/api/relay"}},
	})
	var deployment struct {
		ID         string `json:"id"`
		ReadyState string `json:"readyState"`
		URL        string `json:"url"`
	}
	deployURL := vercelAPI + "/v13/deployments" + teamQuery
	if err := d.api(ctx, "create deployment", "POST", deployURL, in.Token, "application/json", jsonBody(map[string]any{
		"name":    slug,
		"project": project.ID,
		"target":  "production",
		"files": []any{
			map[string]any{
				"file":     "api/relay.js",
				"data":     artifact,
				"encoding": "utf-8",
			},
			map[string]any{
				"file":     "package.json",
				"data":     string(pkgJSON),
				"encoding": "utf-8",
			},
			map[string]any{
				"file":     "vercel.json",
				"data":     string(vercelJSON),
				"encoding": "utf-8",
			},
		},
		"projectSettings": map[string]any{
			"framework": nil,
		},
	}), &deployment); err != nil {
		return "", err
	}
	if !validRemoteID(deployment.ID) || !strings.HasPrefix(deployment.ID, "dpl_") {
		return "", errors.New("Vercel returned an invalid deployment ID")
	}

	for attempt := 0; attempt < vercelPollLimit; attempt++ {
		if deployment.ReadyState == "READY" {
			return vercelEndpoint(deployment.URL)
		}
		if deployment.ReadyState == "ERROR" || deployment.ReadyState == "CANCELED" || deployment.ReadyState == "BLOCKED" {
			return "", fmt.Errorf("Vercel deployment ended in state %s", deployment.ReadyState)
		}
		if attempt == vercelPollLimit-1 {
			break
		}
		if err := d.wait(ctx); err != nil {
			return "", err
		}
		var state struct {
			ReadyState string `json:"readyState"`
			URL        string `json:"url"`
		}
		pollURL := vercelAPI + "/v13/deployments/" + url.PathEscape(deployment.ID) + teamQuery
		if err := d.api(ctx, "poll deployment", "GET", pollURL, in.Token, "", nil, &state); err != nil {
			return "", err
		}
		deployment.ReadyState, deployment.URL = state.ReadyState, state.URL
	}
	return "", errors.New("Vercel deployment did not become ready before the polling limit")
}

func vercelEndpoint(host string) (string, error) {
	host = strings.TrimSuffix(host, ".")
	if strings.Contains(host, "://") || strings.ContainsAny(host, "/?#@") {
		return "", errors.New("Vercel returned an invalid deployment hostname")
	}
	u, err := url.Parse("https://" + host)
	if err != nil || u.Host != host || u.User != nil || u.Port() != "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("Vercel returned an invalid deployment hostname")
	}
	name := strings.ToLower(u.Hostname())
	if name == "vercel.app" || !strings.HasSuffix(name, ".vercel.app") {
		return "", errors.New("Vercel deployment hostname is not under vercel.app")
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("Vercel returned an invalid deployment hostname")
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return "", errors.New("Vercel returned an invalid deployment hostname")
			}
		}
	}
	return "https://" + name + "/api/relay", nil
}
