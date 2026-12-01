package pooldeploy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

type denoRoundTripper func(*http.Request) (*http.Response, error)

func (f denoRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDenoDeployUsesSecretEnvAndPinnedRelay(t *testing.T) {
	secret := strings.Repeat("r", 64)
	origins := []string{"https://api.example.com"}
	var appBody, deployBody map[string]any
	client := &http.Client{Transport: denoRoundTripper(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "api.deno.com" || req.Header.Get("Authorization") != "Bearer deploy-token" {
			t.Fatalf("request escaped Deno API or lacked auth: %s", req.URL)
		}
		var body map[string]any
		if req.Body != nil {
			b, err := io.ReadAll(req.Body)
			if err != nil || json.Unmarshal(b, &body) != nil {
				t.Fatalf("decode body: %v", err)
			}
		}
		switch {
		case req.Method == "POST" && req.URL.Path == "/v2/apps":
			appBody = body
			return denoJSON(200, `{"id":"app_test_123"}`), nil
		case req.Method == "POST" && req.URL.Path == "/v2/apps/app_test_123/deploy":
			deployBody = body
			return denoJSON(200, `{"id":"rev_test_123","status":"queued"}`), nil
		case req.Method == "GET" && req.URL.Path == "/v2/revisions/rev_test_123":
			return denoJSON(200, `{"status":"succeeded"}`), nil
		default:
			t.Fatalf("unexpected Deno request: %s %s", req.Method, req.URL)
			return nil, nil
		}
	})}
	clientAdapter := deployClient{client: client, waitFn: func(context.Context) error { return nil }}
	endpoint, err := clientAdapter.deno(context.Background(), Request{Token: "deploy-token", OrgDomain: "team.deno.net", Origins: origins}, "magpie-relay", secret)
	if err != nil {
		t.Fatal(err)
	}
	if endpoint != "https://magpie-relay.team.deno.net" {
		t.Fatalf("endpoint = %q", endpoint)
	}
	vars, ok := appBody["env_vars"].([]any)
	if !ok || len(vars) != 1 || vars[0].(map[string]any)["secret"] != true || vars[0].(map[string]any)["value"] != secret {
		t.Fatalf("Deno relay secret was not configured as a secret env var: %#v", appBody["env_vars"])
	}
	assets := deployBody["assets"].(map[string]any)
	source := assets["main.ts"].(map[string]any)["content"].(string)
	for _, required := range []string{"MAGPIE_RELAY_TOKEN", "lookup: pinnedLookup", "servername: target.hostname", "request.signal"} {
		if !strings.Contains(source, required) {
			t.Errorf("Deno relay source lacks %q", required)
		}
	}
	if strings.Contains(source, secret) {
		t.Fatal("relay token was embedded in deployed source")
	}
}

func denoJSON(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}
}
