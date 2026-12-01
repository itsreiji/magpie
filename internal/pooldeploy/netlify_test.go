package pooldeploy

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

type netlifyRoundTripper func(*http.Request) (*http.Response, error)

func (f netlifyRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestNetlifyManagedDigestDeploy(t *testing.T) {
	token := "netlify-api-token"
	secret := strings.Repeat("relay-secret-", 4)
	origins := []string{"https://api.example.com", "https://api.example.org"}
	index := []byte("<!doctype html><html><head><meta charset=\"utf-8\"><title>Magpie relay</title></head><body><p>Relay function: <code>/.netlify/functions/relay</code></p></body></html>\n")
	fileHash := sha1.Sum(index)
	fileDigest := hex.EncodeToString(fileHash[:])
	functionDigest := "function-digest-from-request"
	var seen []string
	var uploadedFunction []byte

	client := &http.Client{Transport: netlifyRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "api.netlify.com" {
			t.Fatalf("request escaped fixed Netlify API host: %s", r.URL)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+token {
			t.Fatalf("authorization = %q", got)
		}
		var body []byte
		if r.Body != nil {
			body, _ = io.ReadAll(r.Body)
		}
		seen = append(seen, r.Method+" "+r.URL.RequestURI())
		var code int
		var response string
		switch {
		case r.Method == "GET" && r.URL.Path == "/api/v1/accounts/team-id":
			code, response = 200, `{"id":"team-id","slug":"team-slug"}`
		case r.Method == "POST" && r.URL.Path == "/api/v1/team-slug/sites":
			var create struct {
				Name string `json:"name"`
			}
			if err := json.Unmarshal(body, &create); err != nil || create.Name != "relay-project" {
				t.Fatalf("site request = %s, err=%v", body, err)
			}
			code, response = 201, `{"id":"site-id","account_id":"team-id","ssl_url":"https://relay-site.netlify.app"}`
		case r.Method == "POST" && r.URL.Path == "/api/v1/accounts/team-id/env" && r.URL.Query().Get("site_id") == "site-id":
			var env []struct {
				Key    string   `json:"key"`
				Scopes []string `json:"scopes"`
				Values []struct {
					Value   string `json:"value"`
					Context string `json:"context"`
				} `json:"values"`
				IsSecret bool `json:"is_secret"`
			}
			if err := json.Unmarshal(body, &env); err != nil || len(env) != 1 || env[0].Key != netlifyRelayTokenEnv || !env[0].IsSecret || strings.Join(env[0].Scopes, ",") != "functions" || len(env[0].Values) != 1 || env[0].Values[0].Value != secret || env[0].Values[0].Context != "all" {
				t.Fatalf("function env request = %s, err=%v", body, err)
			}
			code, response = 201, `[]`
		case r.Method == "POST" && r.URL.Path == "/api/v1/sites/site-id/deploys":
			var digest struct {
				Files     map[string]string `json:"files"`
				Functions map[string]string `json:"functions"`
			}
			if err := json.Unmarshal(body, &digest); err != nil || digest.Files["/index.html"] != fileDigest || len(digest.Functions) != 1 || digest.Functions[netlifyFunctionName] == "" {
				t.Fatalf("digest request = %s, err=%v", body, err)
			}
			functionDigest = digest.Functions[netlifyFunctionName]
			code, response = 200, fmt.Sprintf(`{"id":"deploy-id","site_id":"site-id","account_id":"team-id","required":[%q],"required_functions":[%q]}`, fileDigest, functionDigest)
		case r.Method == "PUT" && r.URL.Path == "/api/v1/deploys/deploy-id/files/index.html":
			if !bytes.Equal(body, index) {
				t.Fatalf("index upload = %q", body)
			}
			code, response = 200, `{}`
		case r.Method == "PUT" && r.URL.Path == "/api/v1/deploys/deploy-id/functions/relay" && r.URL.Query().Get("runtime") == "js":
			uploadedFunction = append([]byte(nil), body...)
			code, response = 200, `{}`
		case r.Method == "GET" && r.URL.Path == "/api/v1/deploys/deploy-id":
			code, response = 200, `{"id":"deploy-id","site_id":"site-id","account_id":"team-id","state":"ready"}`
		default:
			t.Fatalf("unexpected Netlify request: %s %s body=%s", r.Method, r.URL, body)
		}
		return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(response)), Request: r}, nil
	})}

	d := deployClient{client: client}
	got, err := d.netlify(context.Background(), Request{
		Name: "Display name", Project: " Relay Project!! ", Token: token, AccountID: "team-id", Origins: origins,
	}, "relay-project", secret)
	if err != nil {
		t.Fatal(err)
	}
	if want := "https://relay-site.netlify.app/.netlify/functions/relay"; got != want {
		t.Fatalf("endpoint = %q, want %q", got, want)
	}
	wantCalls := []string{
		"GET /api/v1/accounts/team-id",
		"POST /api/v1/team-slug/sites",
		"POST /api/v1/accounts/team-id/env?site_id=site-id",
		"POST /api/v1/sites/site-id/deploys",
		"PUT /api/v1/deploys/deploy-id/files/index.html",
		"PUT /api/v1/deploys/deploy-id/functions/relay?runtime=js",
		"GET /api/v1/deploys/deploy-id",
	}
	if strings.Join(seen, "\n") != strings.Join(wantCalls, "\n") {
		t.Fatalf("API calls = %#v, want %#v", seen, wantCalls)
	}
	if len(uploadedFunction) == 0 {
		t.Fatal("Netlify function was not uploaded")
	}
	archive, err := zip.NewReader(bytes.NewReader(uploadedFunction), int64(len(uploadedFunction)))
	if err != nil || len(archive.File) != 1 || archive.File[0].Name != "relay.js" {
		t.Fatalf("function archive = %#v, err=%v", archive, err)
	}
	function, err := archive.File[0].Open()
	if err != nil {
		t.Fatal(err)
	}
	source, err := io.ReadAll(function)
	_ = function.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(source), "exports.handler = (event) => exports.buffered(event,process.env.MAGPIE_RELAY_TOKEN,[\"https://api.example.com\",\"https://api.example.org\"]);") {
		t.Fatalf("handler lacks function secret/origin configuration: %s", source)
	}
	if bytes.Contains(source, []byte(secret)) {
		t.Fatal("relay token was embedded in the function archive")
	}
	gotHash := sha256.Sum256(uploadedFunction)
	if hex.EncodeToString(gotHash[:]) != functionDigest {
		t.Fatal("function upload does not match declared SHA-256")
	}
}

func TestNetlifyRejectsMismatchedTeamBeforeCreatingSite(t *testing.T) {
	var calls int
	d := deployClient{client: &http.Client{Transport: netlifyRoundTripper(func(r *http.Request) (*http.Response, error) {
		calls++
		body := `{"id":"some-other-team","slug":"team-slug"}`
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})}}
	_, err := d.netlify(context.Background(), Request{
		Project: "relay", Token: "api-token", AccountID: "team-id", Origins: []string{"https://api.example.com"},
	}, "relay", strings.Repeat("x", 32))
	if err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("mismatched team error = %v", err)
	}
	if calls != 1 {
		t.Fatalf("made %d vendor calls after mismatch, want only account verification", calls)
	}
}

func TestNetlifyEndpointRequiresNetlifyAppHost(t *testing.T) {
	for _, raw := range []string{
		"https://relay.netlify.app",
		"https://relay.netlify.app/",
	} {
		got, err := netlifyRelayURL(raw)
		if err != nil || got != "https://relay.netlify.app/.netlify/functions/relay" {
			t.Errorf("netlifyRelayURL(%q) = %q, %v", raw, got, err)
		}
	}
	for _, raw := range []string{
		"http://relay.netlify.app",
		"https://relay.netlify.app.attacker.test",
		"https://relay.netlify.app/path",
		"https://user@relay.netlify.app",
		"https://relay.netlify.app?token=secret",
		"https://127.0.0.1",
	} {
		if got, err := netlifyRelayURL(raw); err == nil {
			t.Errorf("netlifyRelayURL(%q) accepted %q", raw, got)
		}
	}
}
