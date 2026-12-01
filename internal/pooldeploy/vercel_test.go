package pooldeploy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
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
