package pooldeploy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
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
