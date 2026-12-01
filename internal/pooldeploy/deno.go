package pooldeploy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

const denoAPI = "https://api.deno.com/v2"

func denoSource(origins []string) (string, error) {
	allowed, err := json.Marshal(origins)
	if err != nil {
		return "", errors.New("could not encode allowed origins")
	}
	relay := strings.ReplaceAll(nodeRelay, "exports.", "relay.")
	return `import { PassThrough, Readable } from "node:stream";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const relay = {};
` + relay + `

Deno.serve(async request => {
  const req = new PassThrough();
  req.method = request.method;
  req.headers = Object.fromEntries(request.headers.entries());
  req.on = req.on.bind(req);
  const res = new PassThrough();
  let status = 502, headers = {};
  let started;
  const ready = new Promise(resolve => { started = resolve; });
  res.writeHead = (code, values) => { status = code; headers = values || {}; res.headersSent = true; started(); return res; };
  res.headersSent = false;
  res.write = ((write) => function(chunk, ...args) { this.headersSent = true; return write.call(this, chunk, ...args); })(res.write);
  res.end = ((end) => function(...args) { this.headersSent = true; return end.apply(this, args); })(res.end);
  res.destroy = res.destroy.bind(res);
  request.signal.addEventListener("abort", () => req.destroy(), { once: true });
  void relay.stream(req, res, Deno.env.get("MAGPIE_RELAY_TOKEN"), ` + string(allowed) + `);
  if (request.body) Readable.fromWeb(request.body).pipe(req); else req.end();
  await ready;
  const body = status === 204 || status === 304 || request.method === "HEAD" ? null : Readable.toWeb(res);
  return new Response(body, { status, headers });
});
`, nil
}

func (d deployClient) deno(ctx context.Context, in Request, slug, secret string) (string, error) {
	if len(slug) < 3 || len(slug) > 32 || strings.Contains(slug, "--") {
		return "", errors.New("Deno app slug must be 3-32 characters without consecutive hyphens")
	}
	if in.OrgDomain == "" {
		return "", errors.New("Deno organization domain is required")
	}
	org, err := url.Parse("https://" + strings.TrimSpace(in.OrgDomain))
	if err != nil || org.Host != strings.TrimSpace(in.OrgDomain) || org.User != nil || org.Port() != "" || !strings.HasSuffix(strings.ToLower(org.Hostname()), ".deno.net") || strings.ContainsAny(org.Hostname(), "@/\\") {
		return "", errors.New("Deno organization domain must be an organization hostname under deno.net")
	}
	orgSlug := strings.Split(org.Hostname(), ".")[0]
	if !validRemoteID(orgSlug) {
		return "", errors.New("Deno organization domain is invalid")
	}
	source, err := denoSource(in.Origins)
	if err != nil {
		return "", err
	}
	var app struct {
		ID string `json:"id"`
	}
	vars := []any{
		map[string]any{"key": "MAGPIE_RELAY_TOKEN", "value": secret, "secret": true, "contexts": "all"},
	}
	if err := d.api(ctx, "create Deno app", "POST", denoAPI+"/apps", in.Token, "application/json", jsonBody(map[string]any{
		"slug":     slug,
		"labels":   map[string]string{"custom.kind": "magpie-proxy-relay"},
		"env_vars": vars,
		"config":   map[string]any{"runtime": map[string]any{"type": "dynamic", "entrypoint": "main.ts"}},
	}), &app); err != nil {
		return "", err
	}
	if !validRemoteID(app.ID) {
		return "", errors.New("Deno returned an invalid app ID")
	}
	var revision struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	assets := map[string]any{"main.ts": map[string]string{"kind": "file", "encoding": "utf-8", "content": source}}
	if err := d.api(ctx, "deploy Deno app", "POST", denoAPI+"/apps/"+url.PathEscape(app.ID)+"/deploy", in.Token, "application/json", jsonBody(map[string]any{"assets": assets}), &revision); err != nil {
		return "", err
	}
	if !validRemoteID(revision.ID) {
		return "", errors.New("Deno returned an invalid revision ID")
	}
	for attempt := 0; attempt < 30 && (revision.Status == "queued" || revision.Status == "building" || revision.Status == ""); attempt++ {
		if err := d.wait(ctx); err != nil {
			return "", err
		}
		var state struct {
			Status string `json:"status"`
		}
		if err := d.api(ctx, "check Deno app readiness", "GET", denoAPI+"/revisions/"+url.PathEscape(revision.ID), in.Token, "", nil, &state); err != nil {
			return "", err
		}
		revision.Status = state.Status
	}
	if revision.Status != "succeeded" {
		return "", fmt.Errorf("Deno deployment ended in state %q", revision.Status)
	}
	return "https://" + slug + "." + orgSlug + ".deno.net", nil
}
