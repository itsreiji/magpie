package pooldeploy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"os/exec"
	"strings"
	"testing"
)

type cloudflareRoundTripper func(*http.Request) (*http.Response, error)

func (f cloudflareRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCloudflareDeployUploadsWorkerSecretAndFindsSubdomain(t *testing.T) {
	secret := strings.Repeat("c", 64)
	origins := []string{"https://api.example.com"}
	var script string
	var metadata map[string]any
	var subdomainEnabled bool
	var uploadURL string
	client := &http.Client{Transport: cloudflareRoundTripper(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "api.cloudflare.com" || req.Header.Get("Authorization") != "Bearer vendor-token" {
			t.Fatalf("request escaped Cloudflare API or lacked auth: %s", req.URL)
		}
		switch {
		case req.Method == http.MethodPut && strings.Contains(req.URL.Path, "/workers/scripts/") && !strings.Contains(req.URL.Path, "/secrets"):
			uploadURL = req.URL.Path
			mediaType, params, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
			if err != nil || !strings.HasPrefix(mediaType, "multipart/form-data") {
				t.Fatalf("upload content type = %q, %v", req.Header.Get("Content-Type"), err)
			}
			partReader := multipart.NewReader(req.Body, params["boundary"])
			partTypes := map[string]string{}
			for {
				part, err := partReader.NextPart()
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
				partTypes[part.FormName()] = part.Header.Get("Content-Type")
				data, _ := io.ReadAll(part)
				if part.FormName() == "index.js" {
					script = string(data)
				} else if part.FormName() == "metadata" {
					if err := json.Unmarshal(data, &metadata); err != nil {
						t.Fatal(err)
					}
				}
			}
			// OmniRoute-compatible Service Worker upload: application/javascript + body_part.
			if partTypes["index.js"] != "application/javascript" {
				t.Fatalf("module part content type = %q, want application/javascript", partTypes["index.js"])
			}
			if partTypes["metadata"] != "application/json" {
				t.Fatalf("metadata part content type = %q, want application/json", partTypes["metadata"])
			}
			if metadata["body_part"] != "index.js" {
				t.Fatalf("body_part = %#v", metadata["body_part"])
			}
			bindings, ok := metadata["bindings"].([]any)
			if !ok || len(bindings) != 1 {
				t.Fatalf("secret binding = %#v", metadata["bindings"])
			}
			binding, ok := bindings[0].(map[string]any)
			if !ok || binding["type"] != "secret_text" || binding["name"] != "MAGPIE_RELAY_TOKEN" || binding["text"] != secret {
				t.Fatalf("secret binding = %#v", bindings[0])
			}
			if !strings.Contains(script, "resolveRelayTarget") || !strings.Contains(script, "isPrivateHostname") || !strings.Contains(script, "x-relay-auth") || !strings.Contains(script, `addEventListener("fetch"`) {
				t.Fatalf("worker source missing OmniRoute relay handlers: %s", script)
			}
			if strings.Contains(script, secret) {
				t.Fatal("relay secret was embedded in worker source")
			}
			if strings.Contains(script, "{{") {
				t.Fatal("worker source still contains template placeholder")
			}
			return cfJSON(200, `{"success":true}`), nil
		case req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/subdomain"):
			body, _ := io.ReadAll(req.Body)
			var payload map[string]bool
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatal(err)
			}
			subdomainEnabled = payload["enabled"]
			return cfJSON(200, `{"success":true}`), nil
		case req.Method == http.MethodGet && strings.HasSuffix(req.URL.Path, "/workers/subdomain"):
			return cfJSON(200, `{"result":{"subdomain":"my-subdomain"}}`), nil
		default:
			t.Fatalf("unexpected Cloudflare request: %s %s", req.Method, req.URL)
			return nil, nil
		}
	})}
	endpoint, err := (deployClient{client: client}).cloudflare(context.Background(), Request{
		Token: "vendor-token", AccountID: "account-id", Origins: origins,
	}, "magpie-relay", secret)
	if err != nil {
		t.Fatal(err)
	}
	if endpoint != "https://magpie-relay.my-subdomain.workers.dev" {
		t.Fatalf("endpoint = %q", endpoint)
	}
	if !strings.HasSuffix(uploadURL, "/workers/scripts/magpie-relay") {
		t.Fatalf("upload URL = %q", uploadURL)
	}
	if !subdomainEnabled {
		t.Fatal("workers.dev subdomain was not enabled")
	}
}

func cfJSON(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewBufferString(body))}
}

func TestCloudflareRelayScriptHardening(t *testing.T) {
	requiredSnippets := []string{
		// Header stripping (outbound & inbound)
		`"content-encoding"`,
		`"content-length"`,
		`"cf-"`,
		`"cdn-loop"`,
		`"x-forwarded-"`,
		`"x-real-ip"`,
		`"x-vercel-"`,
		`"x-relay-"`,
		`"x-magpie-relay-"`,
		`cleanRequestHeaders`,
		`cleanResponseHeaders`,
		// 304 pass-through and 502 error header
		`upstream.status === 304`,
		`"x-magpie-relay-error": "1"`,
		`upstream.status === 204 || upstream.status === 304 || request.method === "HEAD"`,
		// Base-path preservation and path validation in resolveRelayTarget
		`targetUrl.pathname.replace(/\/+$/, "")`,
		`new URL((basePath + relayPath) || "/", targetUrl.origin)`,
		`relayPath.startsWith("//")`,
		`/[\u0000-\u001f\u007f#]/.test(relayPath)`,
		// Expanded isPrivateHostname IPv4 & IPv6 checks
		`a > 255 || b > 255 || c > 255 || d > 255`,
		`a === 192 && b === 0 && c === 2`,
		`a === 192 && b === 88 && c === 99`,
		`a === 198 && (b === 18 || b === 19)`,
		`a === 198 && b === 51 && c === 100`,
		`a === 203 && b === 0 && c === 113`,
		`a >= 224`,
		`"::ffff:"`,
		`"64:ff9b:"`,
		`"100::"`,
		`"2001:db8:"`,
		`"2002:"`,
	}
	for _, snippet := range requiredSnippets {
		if !strings.Contains(cloudflareRelay, snippet) {
			t.Errorf("cloudflareRelay missing expected snippet %q", snippet)
		}
	}
	if got := strings.Count(cloudflareRelay, `"x-magpie-relay-error": "1"`); got < 2 {
		t.Errorf("cloudflareRelay x-magpie-relay-error occurrences = %d, want at least 2 (redirect 502 and catch 502)", got)
	}
	if !strings.Contains(cloudflareRelay, `upstream.body.cancel()`) {
		t.Error("cloudflareRelay should cancel upstream body on rejected 3xx redirects")
	}
}

func TestCloudflareRelayScriptBehaviorInNode(t *testing.T) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node binary not available in PATH")
	}
	testScript := `
import assert from "node:assert/strict";
import { timingSafeEqual } from "node:crypto";
import vm from "node:vm";

const secret = "super-secret-relay-token-with-sufficient-length";
let fetchListener = null;

if (!globalThis.crypto.subtle.timingSafeEqual) {
  globalThis.crypto.subtle.timingSafeEqual = timingSafeEqual;
}

const context = {
  MAGPIE_RELAY_TOKEN: secret,
  TextEncoder,
  URL,
  Headers,
  Request,
  Response,
  crypto: globalThis.crypto,
  fetch: (...args) => globalThis.fetch(...args),
  addEventListener: (event, fn) => {
    if (event === "fetch") fetchListener = fn;
  },
};

vm.runInNewContext(process.env.RELAY_SOURCE, context);
assert.equal(typeof fetchListener, "function", "fetch event listener should be registered");

async function invoke(req) {
  let responsePromise;
  fetchListener({
    request: req,
    respondWith(p) {
      responsePromise = p;
    },
  });
  return await responsePromise;
}

// 1. Auth checks (missing, wrong, wrong-byte-match, valid HEAD probe)
{
  const r1 = await invoke(new Request("https://relay.workers.dev/"));
  assert.equal(r1.status, 401);
  const r2 = await invoke(new Request("https://relay.workers.dev/", { headers: { "x-relay-auth": "wrong" } }));
  assert.equal(r2.status, 401);
  const r3 = await invoke(new Request("https://relay.workers.dev/", {
    headers: { "x-relay-auth": "super-secret-relay-token-with-sufficient-lengtx" },
  }));
  assert.equal(r3.status, 401);
  const rHead = await invoke(new Request("https://relay.workers.dev/", {
    method: "HEAD",
    headers: { "x-relay-auth": secret },
  }));
  assert.equal(rHead.status, 204);
}

// 2. Private/reserved IP & resolveRelayTarget rejections
for (const badTarget of [
  "http://0.0.0.0/x",
  "http://10.0.0.1/x",
  "http://100.64.0.1/x",
  "http://127.0.0.1/x",
  "http://169.254.169.254/x",
  "http://172.16.0.1/x",
  "http://192.0.0.1/x",
  "http://192.0.2.1/x",
  "http://192.88.99.1/x",
  "http://192.168.1.1/x",
  "http://198.18.0.1/x",
  "http://198.51.100.1/x",
  "http://203.0.113.1/x",
  "http://224.0.0.1/x",
  "http://240.0.0.1/x",
  "http://[::]/x",
  "http://[::1]/x",
  "http://[::ffff:127.0.0.1]/x",
  "http://[64:ff9b::1]/x",
  "http://[100::1]/x",
  "http://[2001::1]/x",
  "http://[2001:2::1]/x",
  "http://[2001:db8::1]/x",
  "http://[2002::1]/x",
  "http://[fc00::1]/x",
  "http://[fd00::1]/x",
  "http://[fe80::1]/x",
  "http://[ff02::1]/x",
]) {
  const res = await invoke(new Request("https://relay.workers.dev/", {
    headers: { "x-relay-auth": secret, "x-relay-target": badTarget },
  }));
  assert.equal(res.status, 403, "expected 403 for " + badTarget);
}

for (const badPath of ["//evil.com", "/foo#bar", "/foo\\bar", "/a@b", "/a\x01b", "relative"]) {
  const res = await invoke(new Request("https://relay.workers.dev/", {
    headers: { "x-relay-auth": secret, "x-relay-target": "https://api.example.com/v1/", "x-relay-path": badPath },
  }));
  assert.equal(res.status, 403, "expected 403 for path " + JSON.stringify(badPath));
}

// 3. Mock fetch: base-path preservation, outbound header sanitization, GET has no body/duplex, inbound header stripping
let capturedUrl, capturedInit;
globalThis.fetch = async (url, init) => {
  capturedUrl = url;
  capturedInit = init;
  return new Response("ok", {
    status: 200,
    headers: {
      "content-type": "text/plain",
      "content-encoding": "gzip",
      "content-length": "999",
      "x-vercel-id": "iad1::abc",
      "cf-ray": "123",
      "x-relay-internal": "leak",
      "x-magpie-relay-internal": "leak",
      "connection": "x-custom-hop",
      "x-custom-hop": "drop-me",
      "x-upstream-ok": "keep",
    },
  });
};

{
  const res = await invoke(new Request("https://relay.workers.dev/", {
    method: "GET",
    headers: {
      "x-relay-auth": secret,
      "x-relay-target": "https://api.example.com/v1/",
      "x-relay-path": "/chat/completions?stream=true",
      "x-forwarded-for": "1.2.3.4",
      "forwarded": "for=1.2.3.4",
      "x-real-ip": "1.2.3.4",
      "via": "1.1 cloudflare",
      "cdn-loop": "cloudflare",
      "true-client-ip": "1.2.3.4",
      "cf-connecting-ip": "1.2.3.4",
      "x-vercel-forwarded-for": "1.2.3.4",
      "x-magpie-relay-extra": "secret",
      "connection": "x-hop-req",
      "x-hop-req": "drop",
      "authorization": "Bearer upstream-key",
    },
  }));
  assert.equal(res.status, 200);
  assert.equal(capturedUrl, "https://api.example.com/v1/chat/completions?stream=true");
  assert.equal("body" in capturedInit, false);
  assert.equal("duplex" in capturedInit, false);
  assert.equal(capturedInit.redirect, "manual");
  for (const dropped of [
    "x-relay-auth", "x-relay-target", "x-relay-path", "x-magpie-relay-extra",
    "x-forwarded-for", "forwarded", "x-real-ip", "via", "cdn-loop",
    "true-client-ip", "cf-connecting-ip", "x-vercel-forwarded-for", "x-hop-req",
  ]) {
    assert.equal(capturedInit.headers.has(dropped), false, "outbound header should be stripped: " + dropped);
  }
  assert.equal(capturedInit.headers.get("authorization"), "Bearer upstream-key");

  for (const droppedResp of ["content-encoding", "content-length", "x-vercel-id", "cf-ray", "x-relay-internal", "x-magpie-relay-internal", "x-custom-hop"]) {
    assert.equal(res.headers.has(droppedResp), false, "inbound header should be stripped: " + droppedResp);
  }
  assert.equal(res.headers.get("x-upstream-ok"), "keep");
  assert.equal(await res.text(), "ok");
}

// 4. Public IPv6 (e.g. 2001:4860:4860::8888) is permitted
{
  const res = await invoke(new Request("https://relay.workers.dev/", {
    method: "GET",
    headers: { "x-relay-auth": secret, "x-relay-target": "https://[2001:4860:4860::8888]/dns-query" },
  }));
  assert.equal(res.status, 200);
  assert.equal(capturedUrl, "https://[2001:4860:4860::8888]/dns-query/");
}

// 5. POST sets body and duplex = "half"
{
  const res = await invoke(new Request("https://relay.workers.dev/", {
    method: "POST",
    body: JSON.stringify({ hello: "world" }),
    headers: {
      "x-relay-auth": secret,
      "x-relay-target": "https://api.example.com",
      "x-relay-path": "/v1/messages",
    },
  }));
  assert.equal(res.status, 200);
  assert.equal(capturedInit.duplex, "half");
  assert.ok(capturedInit.body);
}

// 6. HEAD with target and 204 return null body
{
  const resHead = await invoke(new Request("https://relay.workers.dev/", {
    method: "HEAD",
    headers: { "x-relay-auth": secret, "x-relay-target": "https://api.example.com" },
  }));
  assert.equal(resHead.status, 200);
  assert.equal(resHead.body, null);

  globalThis.fetch = async () => new Response(null, { status: 204, headers: { "cf-ray": "999" } });
  const res204 = await invoke(new Request("https://relay.workers.dev/", {
    headers: { "x-relay-auth": secret, "x-relay-target": "https://api.example.com" },
  }));
  assert.equal(res204.status, 204);
  assert.equal(res204.headers.has("cf-ray"), false);
  assert.equal(res204.body, null);
}

// 7. 304 Not Modified passes through with null body and cleaned headers
{
  globalThis.fetch = async () => new Response(null, {
    status: 304,
    headers: { "etag": "\"v1\"", "cf-cache-status": "HIT", "content-length": "0" },
  });
  const res = await invoke(new Request("https://relay.workers.dev/", {
    headers: { "x-relay-auth": secret, "x-relay-target": "https://api.example.com" },
  }));
  assert.equal(res.status, 304);
  assert.equal(res.headers.get("etag"), "\"v1\"");
  assert.equal(res.headers.has("cf-cache-status"), false);
  assert.equal(res.headers.has("content-length"), false);
  assert.equal(res.body, null);
}

// 8. Non-304 3xx returns 502 with x-magpie-relay-error: 1 and cancels upstream body
{
  let canceled = false;
  globalThis.fetch = async () => ({
    status: 302,
    headers: new Headers({ location: "http://127.0.0.1/" }),
    body: { cancel: async () => { canceled = true; } },
  });
  const res = await invoke(new Request("https://relay.workers.dev/", {
    headers: { "x-relay-auth": secret, "x-relay-target": "https://api.example.com" },
  }));
  assert.equal(res.status, 502);
  assert.equal(res.headers.get("x-magpie-relay-error"), "1");
  assert.equal(res.headers.get("content-type"), "application/json");
  assert.equal(canceled, true);
}

// 9. Fetch error returns 502 JSON with x-magpie-relay-error: 1
{
  globalThis.fetch = async () => { throw new Error("network boom"); };
  const res = await invoke(new Request("https://relay.workers.dev/", {
    headers: { "x-relay-auth": secret, "x-relay-target": "https://api.example.com" },
  }));
  assert.equal(res.status, 502);
  assert.equal(res.headers.get("x-magpie-relay-error"), "1");
  assert.equal(res.headers.get("content-type"), "application/json");
  const body = await res.json();
  assert.equal(body.error, "network boom");
}
`
	cmd := exec.Command(nodeBin, "--input-type=module", "-e", testScript)
	cmd.Env = append(cmd.Environ(), "RELAY_SOURCE="+cloudflareRelay)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node behavioral test failed: %v\n%s", err, string(out))
	}
}
