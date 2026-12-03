package gui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yetone/magpie/internal/netproxy"
	"github.com/yetone/magpie/internal/pooldeploy"
	"github.com/yetone/magpie/internal/settings"
)

func TestRelayPoolProbeRejectsRedirect(t *testing.T) {
	for _, kind := range []string{"cloudflare", "vercel", "deno", "netlify"} {
		t.Run(kind, func(t *testing.T) {
			var redirected atomic.Bool
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/elsewhere" {
					redirected.Store(true)
					w.WriteHeader(http.StatusNoContent)
					return
				}
				http.Redirect(w, r, "/elsewhere", http.StatusFound)
			}))
			defer server.Close()
			original := proxyRelayProbeClient
			client := *original
			client.Transport = server.Client().Transport
			proxyRelayProbeClient = &client
			t.Cleanup(func() { proxyRelayProbeClient = original })
			_, err := probeProxyPool(context.Background(), settings.ProxyPool{Kind: kind, Endpoint: server.URL, Token: "secret-token"})
			if redirected.Load() || err == nil {
				t.Fatalf("redirect followed=%v, error=%v; want rejected redirect", redirected.Load(), err)
			}
		})
	}
}

func TestRelayPoolProbeUsesAuthenticatedHead(t *testing.T) {
	const token = "test-relay-token-that-is-not-written-to-response"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			t.Errorf("method = %s, want HEAD", r.Method)
		}
		if r.Header.Get("X-Relay-Target") != "" {
			t.Error("health probe unexpectedly included a provider target")
		}
		if r.Header.Get("x-relay-auth") == token {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.Header.Get("X-Magpie-Relay-Token") == token {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()
	oldClient := proxyRelayProbeClient
	proxyRelayProbeClient = server.Client()
	t.Cleanup(func() { proxyRelayProbeClient = oldClient })
	for _, kind := range []string{"cloudflare", "vercel", "deno"} {
		latency, err := probeProxyPool(context.Background(), settings.ProxyPool{Kind: kind, Endpoint: server.URL, Token: token})
		if err != nil {
			t.Fatalf("%s relay probe failed: %v", kind, err)
		}
		if latency < 0 {
			t.Fatalf("negative latency: %v", latency)
		}
	}
}

func TestCloudflareRelayOriginsUsePresetFallback(t *testing.T) {
	// No providers configured in this home. The relay must still get a real,
	// exact HTTPS allowlist from the built-in presets so deployment isn't
	// blocked before the user has added a provider.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	origins, err := cloudflareRelayOrigins()
	if err != nil {
		t.Fatalf("preset fallback failed: %v", err)
	}
	if len(origins) == 0 {
		t.Fatal("no origins derived from built-in presets")
	}
	found := false
	for _, o := range origins {
		if o == "https://api.openai.com" || o == "https://api.anthropic.com" {
			found = true
		}
	}
	if !found {
		t.Fatalf("well-known provider origins missing: %v", origins)
	}
}

func TestCloudflareRedeployUpdatesExistingPoolAndKeepsItsIdentity(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, ".cache"))
	if err := os.MkdirAll(filepath.Join(home, ".config"), 0o755); err != nil {
		t.Fatal(err)
	}
	pool := settings.ProxyPool{ID: "pool-existing", Name: "magpie", Kind: "cloudflare", Endpoint: "https://magpie.example.workers.dev", Token: strings.Repeat("r", 64), Enabled: true, AllowedOrigins: []string{"https://api.openai.com"}}
	if err := settings.SaveProxyPools([]settings.ProxyPool{pool}); err != nil {
		t.Fatal(err)
	}
	oldDeploy := deployProxyPool
	deployProxyPool = func(_ context.Context, kind pooldeploy.Kind, req pooldeploy.Request) (pooldeploy.Result, error) {
		if kind != pooldeploy.Cloudflare {
			t.Errorf("kind = %q", kind)
		}
		if req.RelayToken != pool.Token {
			t.Error("same-name Worker update did not preserve its relay token")
		}
		if !slices.Contains(req.Origins, "https://api.openai.com") {
			t.Error("refreshed allowlist lost existing provider origin")
		}
		return pooldeploy.Result{Name: "magpie", Endpoint: pool.Endpoint, Token: req.RelayToken}, nil
	}
	t.Cleanup(func() { deployProxyPool = oldDeploy })
	h := Handler(nil, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/proxy-pools/cloudflare-deploy", strings.NewReader(`{"name":"magpie","project":"magpie","accountId":"account123","token":"workers-token"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("redeploy %d: %s", rec.Code, rec.Body.String())
	}
	got := settings.Load().ProxyPools
	if len(got) != 1 || got[0].ID != pool.ID || got[0].Token != pool.Token || got[0].Endpoint != pool.Endpoint {
		t.Fatalf("existing pool identity/token changed: %+v", got)
	}
}

func TestProxyPoolsCRUDAndRedaction(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, ".cache"))
	if err := os.MkdirAll(filepath.Join(home, ".config"), 0o755); err != nil {
		t.Fatal(err)
	}
	h := Handler(nil, nil)
	call := func(method, path, body string) (int, string) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		return rec.Code, rec.Body.String()
	}
	const token = "relay-secret-token-value-with-at-least-thirty-two-characters-with-at-least-thirty-two-characters"
	code, body := call("POST", "/api/proxy-pools", `{"name":"Relay A","kind":"cloudflare","endpoint":"https://relay.example/proxy","enabled":true,"allowedOrigins":["https://api.example"],"token":"`+token+`"}`)
	if code != 201 || strings.Contains(body, token) {
		t.Fatalf("create %d %s", code, body)
	}
	var created proxyPoolJSON
	if err := json.Unmarshal([]byte(body), &created); err != nil {
		t.Fatal(err)
	}
	if created.ID == "" || !created.HasToken {
		t.Fatalf("created view: %+v", created)
	}
	if code, body = call("GET", "/api/proxy-pools/"+created.ID, ""); code != 200 || strings.Contains(body, token) {
		t.Fatalf("get %d %s", code, body)
	}
	if code, body = call("PUT", "/api/proxy-pools/"+created.ID, `{"name":"Relay B","token":""}`); code != 200 || strings.Contains(body, token) {
		t.Fatalf("update %d %s", code, body)
	}
	if got := settings.Load().ProxyPools[0]; got.Name != "Relay B" || got.Token != token {
		t.Fatalf("update lost secret or name: %+v", got)
	}
	if code, body = call("GET", "/api/proxy-pools?active=false", ""); code != 200 || !strings.Contains(body, `"pools":[]`) {
		t.Fatalf("inactive filter %d %s", code, body)
	}
	if code, body = call("GET", "/api/state", ""); code != 200 || strings.Contains(body, token) {
		t.Fatalf("state leaked pool token: %d %s", code, body)
	}
	if code, body = call("GET", "/api/settings", ""); code != 200 || strings.Contains(body, token) {
		t.Fatalf("settings leaked pool token: %d %s", code, body)
	}
	if code, body = call("POST", "/api/proxy-pools", `{"name":"Invalid","kind":"deno","endpoint":"http://relay.example","allowedOrigins":["https://api.example"],"token":"`+token+`"}`); code != 400 {
		t.Fatalf("invalid relay %d %s", code, body)
	}
	if code, body = call("POST", "/api/proxy-pools/cloudflare-deploy", `{"token":"never-return-this"}`); code != 400 || strings.Contains(body, "never-return-this") {
		t.Fatalf("Cloudflare deployment must validate and redact credentials %d %s", code, body)
	}
	if code, body = call("POST", "/api/proxy-pools/vercel-deploy", `{"token":"never-return-this"}`); code != 400 || strings.Contains(body, "never-return-this") {
		t.Fatalf("deployment must validate and redact credentials %d %s", code, body)
	}
	if code, body = call("DELETE", "/api/proxy-pools/not-a-pool", ""); code != 404 {
		t.Fatalf("unknown delete %d %s", code, body)
	}
	if code, body = call("DELETE", "/api/proxy-pools/"+created.ID, ""); code != 204 || body != "" {
		t.Fatalf("delete %d %s", code, body)
	}
}

func TestProxyPoolTestPersistsRedactedResult(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, ".cache"))
	if err := os.MkdirAll(filepath.Join(home, ".config"), 0o755); err != nil {
		t.Fatal(err)
	}
	p := settings.ProxyPool{ID: settings.NewProxyPoolID(), Name: "Local relay", Kind: "cloudflare", Endpoint: "https://relay.example/proxy", Token: "not-for-wire", Enabled: true, AllowedOrigins: []string{"https://api.example"}}
	if err := settings.SaveProxyPools([]settings.ProxyPool{p}); err != nil {
		t.Fatal(err)
	}
	old := proxyPoolProbe
	proxyPoolProbe = func(_ context.Context, got settings.ProxyPool) (time.Duration, error) {
		if got.Token != p.Token {
			t.Error("probe did not receive saved token")
		}
		return 27 * time.Millisecond, nil
	}
	t.Cleanup(func() { proxyPoolProbe = old })
	h := Handler(nil, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/proxy-pools/"+p.ID+"/test", nil))
	if rec.Code != 200 || strings.Contains(rec.Body.String(), p.Token) {
		t.Fatalf("test %d %s", rec.Code, rec.Body.String())
	}
	got := settings.Load().ProxyPools[0]
	if got.TestStatus != "ok" || got.TestLatencyMS != 27 || got.TestedAt == 0 {
		t.Fatalf("probe result not saved: %+v", got)
	}
}

func TestProxyPoolReferenceBlocksSavedProxyDelete(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, ".cache"))
	if err := os.MkdirAll(filepath.Join(home, ".config"), 0o755); err != nil {
		t.Fatal(err)
	}
	h := Handler(nil, nil)
	call := func(method, path, body string) (int, string) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		return rec.Code, rec.Body.String()
	}
	if code, body := call("POST", "/api/proxies/save", `{"name":"Egress","url":"127.0.0.1:7890"}`); code != 200 {
		t.Fatalf("save proxy %d %s", code, body)
	}
	proxyID := settings.Load().Proxies[0].ID
	code, body := call("POST", "/api/proxy-pools", `{"name":"Forward","kind":"http","endpoint":"@`+proxyID+`","enabled":true}`)
	if code != 201 {
		t.Fatalf("create pool %d %s", code, body)
	}
	if code, body = call("POST", "/api/proxies/delete", `{"id":"`+proxyID+`"}`); code != 409 || !strings.Contains(body, "Forward") {
		t.Fatalf("delete referenced proxy %d %s", code, body)
	}
	poolID := settings.Load().ProxyPools[0].ID
	if code, body = call("DELETE", "/api/proxy-pools/"+poolID, ""); code != 204 {
		t.Fatalf("delete pool %d %s", code, body)
	}
	if code, body = call("POST", "/api/proxies/delete", `{"id":"`+proxyID+`"}`); code != 200 {
		t.Fatalf("delete proxy after pool %d %s", code, body)
	}
}

func TestProxyPoolGroupsMembersBulkImportAndFilter(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, ".cache"))
	if err := os.MkdirAll(filepath.Join(home, ".config"), 0o755); err != nil {
		t.Fatal(err)
	}
	origProbe := proxyPoolProbe
	proxyPoolProbe = func(ctx context.Context, p settings.ProxyPool) (time.Duration, error) {
		return 12 * time.Millisecond, nil
	}
	defer func() { proxyPoolProbe = origProbe }()

	h := Handler(nil, nil)
	call := func(method, path, body string) (int, string) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		return rec.Code, rec.Body.String()
	}

	// Invalid bulk import aborts atomically and redacts credentials.
	if code, body := call("POST", "/api/proxy-pools/import", `{"groupName":"BadImport","lines":["http://127.0.0.1:8080","http://alice:supersecret@:badport"]}`); code != 400 || strings.Contains(body, "supersecret") || !strings.Contains(body, "line 2") {
		t.Fatalf("invalid import did not fail cleanly with redacted error: %d %s", code, body)
	}
	if len(settings.Load().ProxyPools) != 0 || len(settings.Load().Proxies) != 0 {
		t.Fatalf("failed atomic import left partial state")
	}

	// Valid bulk import creates saved proxies, leaves, and group atomically.
	code, body := call("POST", "/api/proxy-pools/import", `{"groupName":"EdgeGroup","strategy":"weighted","lines":["http://127.0.0.1:8080","socks5://127.0.0.1:1080"]}`)
	if code != 201 {
		t.Fatalf("valid import failed: %d %s", code, body)
	}
	var imported struct {
		Group proxyPoolJSON `json:"group"`
	}
	if err := json.Unmarshal([]byte(body), &imported); err != nil {
		t.Fatal(err)
	}
	if imported.Group.Kind != settings.PoolKindGroup || len(imported.Group.Members) != 2 {
		t.Fatalf("unexpected imported group: %+v", imported.Group)
	}
	leafID := imported.Group.Members[0].PoolID
	memberID := imported.Group.Members[0].ID

	// Leaf deletion is blocked while group-referenced.
	if code, _ := call("DELETE", "/api/proxy-pools/"+leafID, ""); code != 409 {
		t.Fatalf("expected 409 deleting group-referenced leaf, got %d", code)
	}

	// Update member weight, test group, bulk disable, and remove member.
	if code, body = call("PUT", "/api/proxy-pools/"+imported.Group.ID+"/members/"+memberID, `{"weight":25,"enabled":true}`); code != 200 || !strings.Contains(body, `"weight":25`) {
		t.Fatalf("member update failed: %d %s", code, body)
	}
	if code, body = call("POST", "/api/proxy-pools/"+imported.Group.ID+"/test", `{}`); code != 200 || !strings.Contains(body, `"testOK":true`) {
		t.Fatalf("group test failed: %d %s", code, body)
	}
	if code, body = call("POST", "/api/proxy-pools/"+imported.Group.ID+"/bulk", `{"action":"disable","memberIDs":["`+memberID+`"]}`); code != 200 || !strings.Contains(body, `"ok":true`) {
		t.Fatalf("bulk disable failed: %d %s", code, body)
	}
	if code, body = call("GET", "/api/proxy-pools?kind=group&q=Edge&sort=name&order=asc", ""); code != 200 || !strings.Contains(body, `"EdgeGroup"`) {
		t.Fatalf("filtered list failed: %d %s", code, body)
	}
	if code, _ = call("DELETE", "/api/proxy-pools/"+imported.Group.ID+"/members/"+memberID, ""); code != 204 {
		t.Fatalf("member delete failed: %d", code)
	}
	// Shared leaf still exists after removing membership.
	if code, _ := call("GET", "/api/proxy-pools/"+leafID, ""); code != 200 {
		t.Fatalf("leaf was deleted when membership was removed: %d", code)
	}
}

func TestVercelDeployTwoInputsAndSecretRedaction(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, ".cache"))
	if err := os.MkdirAll(filepath.Join(home, ".config"), 0o755); err != nil {
		t.Fatal(err)
	}

	const vercelToken = "vercel_access_token_secret_do_not_echo"
	const relaySecret = "generated_relay_secret_do_not_echo_in_response_1234567890"
	oldDeploy := deployProxyPool
	deployProxyPool = func(_ context.Context, kind pooldeploy.Kind, req pooldeploy.Request) (pooldeploy.Result, error) {
		if kind != pooldeploy.Vercel {
			t.Fatalf("kind = %q, want vercel", kind)
		}
		if req.Project != "my-vercel-relay" || req.Token != vercelToken {
			t.Fatalf("unexpected deploy request: project=%q", req.Project)
		}
		if len(req.Origins) != 0 {
			t.Fatalf("expected empty Origins for OmniRoute Vercel deploy, got %v", req.Origins)
		}
		return pooldeploy.Result{Name: req.Name, Endpoint: "https://my-vercel-relay.vercel.app/api/relay", Token: relaySecret}, nil
	}
	t.Cleanup(func() { deployProxyPool = oldDeploy })

	h := Handler(nil, nil)
	call := func(method, path, body string) (int, string) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		return rec.Code, rec.Body.String()
	}

	// Failure cases: missing token or missing project name.
	if code, body := call(http.MethodPost, "/api/proxy-pools/vercel-deploy", `{"projectName":"my-vercel-relay","token":""}`); code != http.StatusBadRequest {
		t.Fatalf("missing token status = %d %s", code, body)
	}
	if code, body := call(http.MethodPost, "/api/proxy-pools/vercel-deploy", `{"projectName":"","token":"`+vercelToken+`"}`); code != http.StatusBadRequest || strings.Contains(body, vercelToken) {
		t.Fatalf("missing project status = %d %s", code, body)
	}
	if code, body := call(http.MethodPost, "/api/proxy-pools/cloudflare-deploy", `{"project":"cf-relay","token":"`+vercelToken+`"}`); code != http.StatusBadRequest || strings.Contains(body, vercelToken) {
		t.Fatalf("cloudflare missing accountId status = %d %s", code, body)
	}

	// Success case: exactly 2 inputs (projectName + token).
	code, body := call(http.MethodPost, "/api/proxy-pools/vercel-deploy", `{"projectName":"my-vercel-relay","token":"`+vercelToken+`"}`)
	if code != http.StatusOK {
		t.Fatalf("vercel deploy status = %d %s", code, body)
	}
	if strings.Contains(body, vercelToken) || strings.Contains(body, relaySecret) {
		t.Fatalf("deploy response leaked secret token: %s", body)
	}
	if !strings.Contains(body, `"hasToken":true`) || !strings.Contains(body, `"https://my-vercel-relay.vercel.app/api/relay"`) {
		t.Fatalf("unexpected deploy response: %s", body)
	}
	got := settings.Load().ProxyPools
	if len(got) != 1 || got[0].Kind != "vercel" || got[0].Token != relaySecret || len(got[0].AllowedOrigins) != 0 {
		t.Fatalf("saved vercel pool unexpected: %+v", got)
	}
}

func TestProxyTrafficRowsNameEveryRoute(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, ".cache"))
	if err := os.MkdirAll(filepath.Join(home, ".config"), 0o755); err != nil {
		t.Fatal(err)
	}
	s := settings.Load()
	s.ProxyPools = []settings.ProxyPool{{ID: "ppcf", Name: "Edge CF", Kind: "cloudflare", Endpoint: "https://relay.example.test", Token: "{{SECRET_yjj7jgbd}}", Enabled: true}}
	if err := settings.Save(s); err != nil {
		t.Fatal(err)
	}
	old := proxyTraffic
	proxyTraffic = func() map[string]netproxy.RouteTraffic {
		return map[string]netproxy.RouteTraffic{
			netproxy.DirectRoute: {Upload: 10, Download: 20, Attempts: 2, KnownUploads: 2, CompleteDownloads: 2},
			"ppcf":               {Upload: 100, Download: 200, Attempts: 3, KnownUploads: 3, CompleteDownloads: 2, SendFailures: 1},
			"ppgone":             {Upload: 5, Download: 7, Attempts: 1, KnownUploads: 1, CompleteDownloads: 1},
		}
	}
	t.Cleanup(func() { proxyTraffic = old })

	rec := httptest.NewRecorder()
	Handler(nil, nil).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/proxy-traffic", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "{{SECRET_yjj7jgbd}}") {
		t.Fatal("traffic response leaked a relay token")
	}
	var got struct {
		Since int64 `json:"since"`
		Rows  []struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
			netproxy.RouteTraffic
		} `json:"rows"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Since == 0 {
		t.Fatal("no metering start time")
	}
	byKind := map[string]netproxy.RouteTraffic{}
	names := map[string]string{}
	for _, r := range got.Rows {
		byKind[r.Kind+":"+r.Name] = r.RouteTraffic
		names[r.Kind] = r.Name
	}
	if o := byKind["overall:"]; o.Attempts != 6 || o.Upload != 115 || o.Download != 227 || o.SendFailures != 1 {
		t.Fatalf("overall = %+v", o)
	}
	if p := byKind["pools:"]; p.Attempts != 4 || p.Upload != 105 {
		t.Fatalf("pool subtotal = %+v", p)
	}
	if d := byKind["direct:"]; d.Attempts != 2 || d.Upload != 10 {
		t.Fatalf("not through a pool = %+v", d)
	}
	if p := byKind["pool:Edge CF"]; p.Attempts != 3 {
		t.Fatalf("named pool = %+v (rows %+v)", p, got.Rows)
	}
	if names["removed"] != "ppgone" {
		t.Fatalf("removed pool row = %q", names["removed"])
	}
}
