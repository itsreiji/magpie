package pooldeploy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"strings"
)

const cloudflareAPI = "https://api.cloudflare.com/client/v4"

// cloudflareRelay runs on Cloudflare Workers using OmniRoute's Service Worker
// format (addEventListener("fetch", ...), x-relay-auth, resolveRelayTarget,
// isPrivateHostname) with MAGPIE_RELAY_TOKEN supplied as a secret_text binding.
const cloudflareRelay = `
const encoder = new TextEncoder();
function safeEqual(a, b) {
  if (!a || !b) return false;
  const x = encoder.encode(String(a));
  const y = encoder.encode(String(b));
  if (x.byteLength !== y.byteLength) return false;
  return crypto.subtle.timingSafeEqual(x, y);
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
      h.startsWith("100::") ||
      h.startsWith("0100::") ||
      h.startsWith("2001::") ||
      h.startsWith("2001:db8:") ||
      h.startsWith("2001:0db8:") ||
      /^2001:0?[01][0-9a-f]{2}:/.test(h) ||
      /^2001:0{0,2}[0-9a-f]{1,2}:/.test(h) ||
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
async function handleRelay(request) {
  const expected = typeof MAGPIE_RELAY_TOKEN !== "undefined" ? MAGPIE_RELAY_TOKEN : "";
  if (!safeEqual(request.headers.get("x-relay-auth"), expected)) {
    return new Response("Unauthorized", { status: 401 });
  }
  if (request.method === "HEAD" && !request.headers.get("x-relay-target")) {
    return new Response(null, { status: 204, headers: { "cache-control": "no-store" } });
  }
  const target = request.headers.get("x-relay-target");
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
  const relayPath = request.headers.get("x-relay-path") || "/";
  const resolved = resolveRelayTarget(target, relayPath);
  if (!resolved.ok) return new Response(resolved.reason, { status: resolved.status });
  const headers = cleanRequestHeaders(request.headers);
  const init = { method: request.method, headers, redirect: "manual" };
  if (request.method !== "GET" && request.method !== "HEAD") {
    init.body = request.body;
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
    const body = (upstream.status === 204 || upstream.status === 304 || request.method === "HEAD") ? null : upstream.body;
    return new Response(body, { status: upstream.status, headers: respHeaders });
  } catch (error) {
    return new Response(JSON.stringify({ error: error && error.message ? error.message : "relay error" }), {
      status: 502,
      headers: { "content-type": "application/json", "x-magpie-relay-error": "1" },
    });
  }
}
addEventListener("fetch", (event) => {
  event.respondWith(handleRelay(event.request));
});
`

func (d deployClient) cloudflare(ctx context.Context, in Request, slug, secret string) (string, error) {
	if !validSlug(slug) {
		return "", errors.New("Cloudflare Worker name is invalid")
	}
	if !validRemoteID(in.AccountID) {
		return "", errors.New("Cloudflare account ID is required and must be valid")
	}
	if len(secret) < 32 || len(secret) > 4096 {
		return "", errors.New("relay token must contain at least 32 characters")
	}
	if len(in.Origins) > 0 {
		if err := validOrigins(in.Origins); err != nil {
			return "", fmt.Errorf("invalid relay configuration: %w", err)
		}
	}

	// The token is never written into the Worker source: only the env binding.
	workerSource := cloudflareRelay

	uploadURL := fmt.Sprintf("%s/accounts/%s/workers/scripts/%s", cloudflareAPI, url.PathEscape(in.AccountID), url.PathEscape(slug))
	var buffer bytes.Buffer
	writer := multipart.NewWriter(&buffer)
	// OmniRoute Service Worker upload uses body_part="index.js" and
	// Content-Type: application/javascript with metadata as application/json.
	metadata := map[string]any{
		"body_part":          "index.js",
		"compatibility_date": "2026-03-20",
		"bindings": []any{
			map[string]string{"type": "secret_text", "name": "MAGPIE_RELAY_TOKEN", "text": secret},
		},
		"observability": map[string]bool{"enabled": true},
	}
	metaBytes, _ := json.Marshal(metadata)
	metaHeader := textproto.MIMEHeader{}
	metaHeader.Set("Content-Disposition", `form-data; name="metadata"`)
	metaHeader.Set("Content-Type", "application/json")
	meta, err := writer.CreatePart(metaHeader)
	if err != nil {
		return "", errors.New("could not prepare Worker metadata")
	}
	_, _ = meta.Write(metaBytes)
	scriptHeader := textproto.MIMEHeader{}
	scriptHeader.Set("Content-Disposition", `form-data; name="index.js"; filename="index.js"`)
	scriptHeader.Set("Content-Type", "application/javascript")
	script, err := writer.CreatePart(scriptHeader)
	if err != nil {
		return "", errors.New("could not prepare Worker script")
	}
	_, _ = io.WriteString(script, workerSource)
	if err := writer.Close(); err != nil {
		return "", errors.New("could not finish Worker upload")
	}

	if err := d.api(ctx, "upload Cloudflare Worker", http.MethodPut, uploadURL, in.Token, writer.FormDataContentType(), bytes.NewReader(buffer.Bytes()), nil); err != nil {
		return "", err
	}
	// Enable workers.dev for this script; ignore non-fatal errors here since
	// some accounts already have subdomains enabled and GET /workers/subdomain
	// is the authoritative check (matching OmniRoute).
	_ = d.api(ctx, "enable Cloudflare Worker subdomain", http.MethodPost, uploadURL+"/subdomain", in.Token, "application/json", jsonBody(map[string]bool{"enabled": true}), nil)

	subdomainURL := fmt.Sprintf("%s/accounts/%s/workers/subdomain", cloudflareAPI, url.PathEscape(in.AccountID))
	var subdomain struct {
		Result struct {
			Subdomain string `json:"subdomain"`
		} `json:"result"`
	}
	if err := d.api(ctx, "resolve Cloudflare subdomain", http.MethodGet, subdomainURL, in.Token, "", nil, &subdomain); err != nil {
		return "", err
	}
	base := strings.ToLower(strings.TrimSpace(subdomain.Result.Subdomain))
	if !validRemoteID(base) {
		return "", errors.New("Cloudflare account has no usable workers.dev subdomain; enable it in the dashboard and retry")
	}
	endpoint := fmt.Sprintf("https://%s.%s.workers.dev", slug, base)
	if err := ValidateRelayRegistration(string(Cloudflare), endpoint, in.Origins, secret); err != nil {
		return "", fmt.Errorf("invalid deployed Worker endpoint: %w", err)
	}
	return endpoint, nil
}
