package pooldeploy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"testing"
)

type vercelRoundTripFunc func(*http.Request) (*http.Response, error)

func (f vercelRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestVercelDeployCreatesEncryptedRelayAndReturnsFixedEndpoint(t *testing.T) {
	const secret = "relay-secret-that-must-not-be-in-the-artifact"
	var methods []string
	var env map[string]any
	var deployment map[string]any
	client := &http.Client{Transport: vercelRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "api.vercel.com" {
			t.Fatalf("request escaped Vercel API: %s", req.URL)
		}
		if req.Header.Get("Authorization") != "Bearer vendor-token" {
			t.Errorf("authorization = %q", req.Header.Get("Authorization"))
		}
		methods = append(methods, req.Method+" "+req.URL.EscapedPath())
		if req.URL.Query().Get("teamId") != "team_test_1" {
			t.Errorf("teamId query = %q", req.URL.Query().Get("teamId"))
		}
		var body any
		if req.Body != nil {
			b, err := io.ReadAll(req.Body)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(b, &body); err != nil {
				t.Fatalf("decode request body: %v", err)
			}
		}
		switch {
		case req.Method == "POST" && req.URL.Path == "/v11/projects":
			projectBody := body.(map[string]any)
			if _, changed := projectBody["ssoProtection"]; changed {
				t.Error("project creation changed SSO protection")
			}
			return vercelJSON(200, `{"id":"prj_test_1"}`), nil
		case req.Method == "PATCH" && req.URL.Path == "/v9/projects/prj_test_1":
			patchBody := body.(map[string]any)
			if v, ok := patchBody["ssoProtection"]; !ok || v != nil {
				t.Errorf("ssoProtection patch = %#v, want nil", patchBody)
			}
			return vercelJSON(200, `{"id":"prj_test_1"}`), nil
		case req.Method == "POST" && req.URL.Path == "/v10/projects/prj_test_1/env":
			b, _ := json.Marshal(body)
			var values []map[string]any
			if err := json.Unmarshal(b, &values); err != nil {
				t.Fatalf("environment variables must be sent as an array: %v", err)
			}
			env = values[0]
			return vercelJSON(200, `{"created":true}`), nil
		case req.Method == "POST" && req.URL.Path == "/v13/deployments":
			deployment = body.(map[string]any)
			if _, changed := deployment["ssoProtection"]; changed {
				t.Error("deployment changed SSO protection")
			}
			return vercelJSON(200, `{"id":"dpl_test_2","readyState":"QUEUED"}`), nil
		case req.Method == "GET" && req.URL.Path == "/v13/deployments/dpl_test_2":
			return vercelJSON(200, `{"readyState":"READY","url":"relay-test.vercel.app"}`), nil
		default:
			t.Fatalf("unexpected Vercel request: %s %s", req.Method, req.URL)
			return nil, nil
		}
	})}
	in := Request{Name: "relay", Project: "project", Token: "vendor-token", AccountID: "team_test_1", Origins: []string{"https://api.example.com", "https://models.example.org"}}
	got, err := (deployClient{client: client}).vercel(context.Background(), in, "relay-unique-slug", secret)
	if err != nil {
		t.Fatal(err)
	}
	if got != "https://relay-test.vercel.app/api/relay" {
		t.Fatalf("endpoint = %q", got)
	}
	if len(methods) != 5 {
		t.Fatalf("API calls = %#v", methods)
	}
	if env["key"] != "MAGPIE_RELAY_TOKEN" || env["value"] != secret || env["type"] != "encrypted" {
		t.Errorf("runtime environment variable = %#v", env)
	}
	target, ok := env["target"].([]any)
	if !ok || len(target) != 1 || target[0] != "production" {
		t.Errorf("runtime environment target = %#v", env["target"])
	}
	files, ok := deployment["files"].([]any)
	if !ok || len(files) != 3 {
		t.Fatalf("deployment files = %#v", deployment["files"])
	}
	file := files[0].(map[string]any)
	if file["file"] != "api/relay.js" || file["encoding"] != "utf-8" {
		t.Errorf("relay artifact metadata = %#v", file)
	}
	if files[1].(map[string]any)["file"] != "package.json" || files[2].(map[string]any)["file"] != "vercel.json" {
		t.Errorf("unexpected extra deployment files = %#v", files[1:])
	}
	artifact, ok := file["data"].(string)
	if !ok || !strings.Contains(artifact, `runtime: "edge"`) || !strings.Contains(artifact, "resolveRelayTarget") || !strings.Contains(artifact, "isPrivateHostname") || !strings.Contains(artifact, "x-relay-auth") {
		t.Errorf("artifact does not use OmniRoute edge relay handler: %q", artifact)
	}
	if strings.Contains(artifact, secret) {
		t.Error("runtime secret leaked into deployment source")
	}
}

func TestVercelRedeployExistingProjectResolvesBySlugAndUpsertsEnv(t *testing.T) {
	const secret = "relay-secret-existing-project-must-not-leak"
	var sawLookup, sawUpsert bool
	client := &http.Client{Transport: vercelRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch {
		case req.Method == "POST" && req.URL.Path == "/v11/projects":
			return vercelJSON(409, `{"error":{"message":"Project already exists"}}`), nil
		case req.Method == "GET" && req.URL.Path == "/v9/projects/my-relay":
			sawLookup = true
			return vercelJSON(200, `{"id":"prj_existing_1"}`), nil
		case req.Method == "PATCH" && req.URL.Path == "/v9/projects/prj_existing_1":
			return vercelJSON(200, `{"id":"prj_existing_1"}`), nil
		case req.Method == "POST" && req.URL.Path == "/v10/projects/prj_existing_1/env":
			sawUpsert = req.URL.Query().Get("upsert") == "true"
			return vercelJSON(200, `{"created":true}`), nil
		case req.Method == "POST" && req.URL.Path == "/v13/deployments":
			return vercelJSON(200, `{"id":"dpl_existing_2","readyState":"READY","url":"my-relay.vercel.app"}`), nil
		default:
			t.Fatalf("unexpected Vercel request: %s %s", req.Method, req.URL)
			return nil, nil
		}
	})}
	in := Request{Token: "vercel-access-token", Origins: []string{"https://api.openai.com"}}
	got, err := (deployClient{client: client}).vercel(context.Background(), in, "my-relay", secret)
	if err != nil {
		t.Fatal(err)
	}
	if got != "https://my-relay.vercel.app/api/relay" {
		t.Fatalf("endpoint = %q", got)
	}
	if !sawLookup || !sawUpsert {
		t.Fatalf("expected project lookup (%v) and env upsert (%v)", sawLookup, sawUpsert)
	}
}

func TestVercelRejectsInvalidIDsAndDeploymentHosts(t *testing.T) {
	tests := []struct {
		name    string
		project string
		deploy  string
		host    string
		wantErr bool
	}{
		{name: "invalid project id", project: "prj_bad/id", deploy: "dpl_test", host: "relay.vercel.app", wantErr: true},
		{name: "invalid deployment id", project: "prj_test", deploy: "dpl_bad.id", host: "relay.vercel.app", wantErr: true},
		{name: "outside vercel domain", project: "prj_test", deploy: "dpl_test", host: "relay.example.com", wantErr: true},
		{name: "apex domain", project: "prj_test", deploy: "dpl_test", host: "vercel.app", wantErr: true},
		{name: "port", project: "prj_test", deploy: "dpl_test", host: "relay.vercel.app:443", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: vercelRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				switch req.URL.Path {
				case "/v11/projects":
					return vercelJSON(200, `{"id":"`+tc.project+`"}`), nil
				case "/v9/projects/" + url.PathEscape(tc.project):
					return vercelJSON(200, `{}`), nil
				case "/v10/projects/" + url.PathEscape(tc.project) + "/env":
					return vercelJSON(200, `{}`), nil
				case "/v13/deployments":
					return vercelJSON(200, `{"id":"`+tc.deploy+`","readyState":"READY","url":"`+tc.host+`"}`), nil
				default:
					t.Fatalf("unexpected request: %s", req.URL)
					return nil, nil
				}
			})}
			_, err := (deployClient{client: client}).vercel(context.Background(), Request{Token: "token"}, "slug", "secret")
			if (err != nil) != tc.wantErr {
				t.Fatalf("vercel error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func vercelJSON(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestVercelRelayScriptHardening(t *testing.T) {
	requiredSnippets := []string{
		// Constant-time auth
		`new TextEncoder()`,
		`function safeEqual(a, b)`,
		`crypto.subtle.timingSafeEqual(x, y)`,
		`!safeEqual(auth, expected)`,
		// Header stripping (outbound & inbound)
		`stripConnectionListedHeaders`,
		`"content-encoding"`,
		`"content-length"`,
		`"cf-"`,
		`"cdn-loop"`,
		`"forwarded"`,
		`"x-forwarded-"`,
		`"x-real-ip"`,
		`"via"`,
		`"true-client-ip"`,
		`"x-vercel-"`,
		`"x-relay-"`,
		`"x-magpie-relay-"`,
		`cleanRequestHeaders`,
		`cleanResponseHeaders`,
		// Request body/duplex gating and try/catch 502 error header
		`req.method !== "GET" && req.method !== "HEAD"`,
		`init.body = req.body`,
		`init.duplex = "half"`,
		`try {`,
		`} catch (error) {`,
		`"x-magpie-relay-error": "1"`,
		// 304 pass-through and non-304 3xx rejection
		`upstream.status === 304`,
		`upstream.status >= 300 && upstream.status < 400 && upstream.status !== 304`,
		`upstream.status === 204 || upstream.status === 304 || req.method === "HEAD"`,
		// Base-path preservation and path validation in resolveRelayTarget
		`targetUrl.pathname.replace(/\/+$/, "")`,
		`new URL((basePath + relayPath) || "/", targetUrl.origin)`,
		`relayPath.startsWith("//")`,
		`/[\u0000-\u001f\u007f#]/.test(relayPath)`,
		// Expanded isPrivateHostname IPv4 & IPv6 checks
		`a > 255 || b > 255 || c > 255 || d > 255`,
		`a === 192 && b === 0 && c === 0`,
		`a === 192 && b === 0 && c === 2`,
		`a === 192 && b === 88 && c === 99`,
		`a === 198 && (b === 18 || b === 19)`,
		`a === 198 && b === 51 && c === 100`,
		`a === 203 && b === 0 && c === 113`,
		`a >= 224`,
		`"::ffff:"`,
		`"64:ff9b:"`,
		`"100:"`,
		`"2001:db8:"`,
		`"2002:"`,
	}
	for _, snippet := range requiredSnippets {
		if !strings.Contains(vercelEdgeRelay, snippet) {
			t.Errorf("vercelEdgeRelay missing expected snippet %q", snippet)
		}
	}
	if strings.Contains(vercelEdgeRelay, "auth !== expected") {
		t.Error("vercelEdgeRelay must not use non-constant-time auth !== expected")
	}
	if got := strings.Count(vercelEdgeRelay, `"x-magpie-relay-error": "1"`); got < 2 {
		t.Errorf("vercelEdgeRelay x-magpie-relay-error occurrences = %d, want at least 2 (redirect 502 and catch 502)", got)
	}
	if !strings.Contains(vercelEdgeRelay, `upstream.body.cancel()`) {
		t.Error("vercelEdgeRelay should cancel upstream body on rejected 3xx redirects")
	}
}

func TestVercelRelayScriptBehaviorInNode(t *testing.T) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node binary not available in PATH")
	}
	testScript := `
import assert from "node:assert/strict";

const secret = "super-secret-relay-token-with-sufficient-length";
process.env.MAGPIE_RELAY_TOKEN = secret;

const source = process.env.RELAY_SOURCE;
const dataUrl = "data:text/javascript;base64," + Buffer.from(source, "utf8").toString("base64");
const mod = await import(dataUrl);
const handler = mod.default;

// 1. Auth checks (missing, wrong, wrong length, valid)
{
  const r1 = await handler(new Request("https://relay.vercel.app/api/relay"));
  assert.equal(r1.status, 401);
  const r2 = await handler(new Request("https://relay.vercel.app/api/relay", { headers: { "x-relay-auth": "wrong" } }));
  assert.equal(r2.status, 401);
  const r3 = await handler(new Request("https://relay.vercel.app/api/relay", {
    headers: { "x-relay-auth": "super-secret-relay-token-with-sufficient-lengtx" },
  }));
  assert.equal(r3.status, 401);
  const rHead = await handler(new Request("https://relay.vercel.app/api/relay", {
    method: "HEAD",
    headers: { "x-relay-auth": secret },
  }));
  assert.equal(rHead.status, 204);
}

// 2. Private/reserved IP & resolveRelayTarget rejections
for (const badTarget of [
  "http://127.0.0.1/x",
  "http://192.0.2.1/x",
  "http://192.88.99.1/x",
  "http://198.18.0.1/x",
  "http://198.51.100.1/x",
  "http://203.0.113.1/x",
  "http://224.0.0.1/x",
  "http://[::ffff:127.0.0.1]/x",
  "http://[64:ff9b::1]/x",
  "http://[100::1]/x",
  "http://[2001:db8::1]/x",
  "http://[2002::1]/x",
]) {
  const res = await handler(new Request("https://relay.vercel.app/api/relay", {
    headers: { "x-relay-auth": secret, "x-relay-target": badTarget },
  }));
  assert.equal(res.status, 403, "expected 403 for " + badTarget);
}

for (const badPath of ["//evil.com", "/foo#bar", "/foo\\bar", "/a@b", "/a\x01b", "relative"]) {
  const res = await handler(new Request("https://relay.vercel.app/api/relay", {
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
  const res = await handler(new Request("https://relay.vercel.app/api/relay", {
    method: "GET",
    headers: {
      "x-relay-auth": secret,
      "x-relay-target": "https://api.example.com/v1/",
      "x-relay-path": "/chat/completions?stream=true",
      "x-forwarded-for": "1.2.3.4",
      "forwarded": "for=1.2.3.4",
      "x-real-ip": "1.2.3.4",
      "via": "1.1 vercel",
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

// 4. POST sets body and duplex = "half"
{
  const res = await handler(new Request("https://relay.vercel.app/api/relay", {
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

// 5. 304 Not Modified passes through with null body and cleaned headers
{
  globalThis.fetch = async () => new Response(null, {
    status: 304,
    headers: { "etag": "\"v1\"", "x-vercel-cache": "HIT", "content-length": "0" },
  });
  const res = await handler(new Request("https://relay.vercel.app/api/relay", {
    headers: { "x-relay-auth": secret, "x-relay-target": "https://api.example.com" },
  }));
  assert.equal(res.status, 304);
  assert.equal(res.headers.get("etag"), "\"v1\"");
  assert.equal(res.headers.has("x-vercel-cache"), false);
  assert.equal(res.headers.has("content-length"), false);
  assert.equal(res.body, null);
}

// 6. Non-304 3xx returns 502 with x-magpie-relay-error: 1 and cancels upstream body
{
  let canceled = false;
  globalThis.fetch = async () => ({
    status: 302,
    headers: new Headers({ location: "http://127.0.0.1/" }),
    body: { cancel: async () => { canceled = true; } },
  });
  const res = await handler(new Request("https://relay.vercel.app/api/relay", {
    headers: { "x-relay-auth": secret, "x-relay-target": "https://api.example.com" },
  }));
  assert.equal(res.status, 502);
  assert.equal(res.headers.get("x-magpie-relay-error"), "1");
  assert.equal(res.headers.get("content-type"), "application/json");
  assert.equal(canceled, true);
}

// 7. Fetch error returns 502 JSON with x-magpie-relay-error: 1
{
  globalThis.fetch = async () => { throw new Error("network boom"); };
  const res = await handler(new Request("https://relay.vercel.app/api/relay", {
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
	cmd.Env = append(cmd.Environ(), "RELAY_SOURCE="+vercelEdgeRelay)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node behavioral test failed: %v\n%s", err, string(out))
	}
}
