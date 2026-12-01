package pooldeploy

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/yetone/magpie/internal/lazyre"
)

const (
	netlifyAPI           = "https://api.netlify.com/api/v1"
	netlifyFunctionName  = "relay"
	netlifyFunctionPath  = "/.netlify/functions/relay"
	netlifyRelayTokenEnv = "MAGPIE_RELAY_TOKEN"
)

var netlifyAccountSlug = lazyre.New(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

type netlifySite struct {
	ID        string `json:"id"`
	URL       string `json:"url"`
	SSLURL    string `json:"ssl_url"`
	AccountID string `json:"account_id"`
}

type netlifyAccount struct {
	ID   string `json:"id"`
	Slug string `json:"slug"`
}

type netlifyDeploy struct {
	ID               string   `json:"id"`
	SiteID           string   `json:"site_id"`
	AccountID        string   `json:"account_id"`
	State            string   `json:"state"`
	ErrorMessage     string   `json:"error_message"`
	Required         []string `json:"required"`
	RequiredFunction []string `json:"required_functions"`
}

// netlify creates a team-owned site, installs its function-only relay secret,
// uploads a digest deploy, and returns the verified function endpoint.
func (d deployClient) netlify(ctx context.Context, in Request, slug, secret string) (string, error) {
	slug = strings.ToLower(strings.TrimSpace(slug))
	if !validSlug(slug) {
		return "", errors.New("netlify site slug is invalid")
	}
	if !validRemoteID(in.AccountID) {
		return "", errors.New("netlify account ID is required")
	}
	if len(secret) < 32 || len(secret) > 4096 {
		return "", errors.New("relay token must contain at least 32 characters")
	}
	if err := ValidateRegistration("https://relay.example.net", in.Origins, secret); err != nil {
		return "", fmt.Errorf("invalid relay configuration: %w", err)
	}
	var account netlifyAccount
	if err := d.api(ctx, "verify account", "GET", netlifyAPI+"/accounts/"+url.PathEscape(in.AccountID), in.Token, "", nil, &account); err != nil {
		return "", err
	}
	if account.ID != in.AccountID || !netlifyAccountSlug.MatchString(account.Slug) {
		return "", errors.New("netlify account response does not match the selected team")
	}

	var site netlifySite
	if err := d.api(ctx, "create site", "POST", netlifyAPI+"/"+url.PathEscape(account.Slug)+"/sites", in.Token, "application/json", jsonBody(map[string]string{"name": slug}), &site); err != nil {
		return "", err
	}
	if !validRemoteID(site.ID) || site.AccountID != in.AccountID {
		return "", errors.New("netlify created a site outside the selected team")
	}

	envURL := netlifyAPI + "/accounts/" + url.PathEscape(in.AccountID) + "/env?site_id=" + url.QueryEscape(site.ID)
	env := []map[string]any{{
		"key":       netlifyRelayTokenEnv,
		"scopes":    []string{"functions"},
		"values":    []map[string]string{{"value": secret, "context": "all"}},
		"is_secret": true,
	}}
	if err := d.api(ctx, "configure function secret", "POST", envURL, in.Token, "application/json", jsonBody(env), nil); err != nil {
		return "", err
	}

	origins, err := json.Marshal(in.Origins)
	if err != nil {
		return "", errors.New("could not encode relay origins")
	}
	functionSource := nodeRelay + "\nexports.handler = (event) => exports.buffered(event,process.env." + netlifyRelayTokenEnv + "," + string(origins) + ");\n"
	index := []byte("<!doctype html><html><head><meta charset=\"utf-8\"><title>Magpie relay</title></head><body><p>Relay function: <code>" + netlifyFunctionPath + "</code></p></body></html>\n")
	functionZip, err := netlifyFunctionZip(functionSource)
	if err != nil {
		return "", fmt.Errorf("build netlify function: %w", err)
	}
	fileHash := sha1.Sum(index)
	functionHash := sha256.Sum256(functionZip)
	fileDigest := hex.EncodeToString(fileHash[:])
	functionDigest := hex.EncodeToString(functionHash[:])

	var deploy netlifyDeploy
	if err := d.api(ctx, "create deploy", "POST", netlifyAPI+"/sites/"+url.PathEscape(site.ID)+"/deploys", in.Token, "application/json", jsonBody(map[string]any{
		"files":     map[string]string{"/index.html": fileDigest},
		"functions": map[string]string{netlifyFunctionName: functionDigest},
	}), &deploy); err != nil {
		return "", err
	}
	if !validRemoteID(deploy.ID) || (deploy.SiteID != "" && deploy.SiteID != site.ID) || (deploy.AccountID != "" && deploy.AccountID != in.AccountID) {
		return "", errors.New("netlify deploy response did not match the selected team")
	}

	if includesDigest(deploy.Required, fileDigest) {
		fileURL := netlifyAPI + "/deploys/" + url.PathEscape(deploy.ID) + "/files/index.html"
		if err := d.api(ctx, "upload site file", "PUT", fileURL, in.Token, "application/octet-stream", bytes.NewReader(index), nil); err != nil {
			return "", err
		}
	}
	if includesDigest(deploy.RequiredFunction, functionDigest) {
		functionURL := netlifyAPI + "/deploys/" + url.PathEscape(deploy.ID) + "/functions/" + netlifyFunctionName + "?runtime=js"
		if err := d.api(ctx, "upload function", "PUT", functionURL, in.Token, "application/octet-stream", bytes.NewReader(functionZip), nil); err != nil {
			return "", err
		}
	}

	for firstPoll := true; ; firstPoll = false {
		if !firstPoll {
			if err := wait(ctx); err != nil {
				return "", err
			}
		}
		var status netlifyDeploy
		deployURL := netlifyAPI + "/deploys/" + url.PathEscape(deploy.ID)
		if err := d.api(ctx, "wait for deploy", "GET", deployURL, in.Token, "", nil, &status); err != nil {
			return "", err
		}
		if status.ID != "" && status.ID != deploy.ID {
			return "", errors.New("netlify returned a different deploy while polling")
		}
		if (status.SiteID != "" && status.SiteID != site.ID) || (status.AccountID != "" && status.AccountID != in.AccountID) {
			return "", errors.New("netlify deploy moved outside the selected team")
		}
		switch status.State {
		case "ready":
			endpoint, err := netlifyRelayURL(site.SSLURL, site.URL)
			if err != nil {
				return "", err
			}
			return endpoint, nil
		case "error":
			return "", errors.New("netlify deploy failed")
		}
	}
}

func netlifyFunctionZip(source string) ([]byte, error) {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	w, err := z.Create(netlifyFunctionName + ".js")
	if err != nil {
		return nil, err
	}
	if _, err := io.WriteString(w, source); err != nil {
		return nil, err
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func includesDigest(hashes []string, digest string) bool {
	for _, hash := range hashes {
		if hash == digest {
			return true
		}
	}
	return false
}

func netlifyRelayURL(rawURLs ...string) (string, error) {
	for _, raw := range rawURLs {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || (u.Path != "" && u.Path != "/") || (u.Port() != "" && u.Port() != "443") {
			continue
		}
		host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		if !strings.HasSuffix(host, ".netlify.app") {
			continue
		}
		siteHost := strings.TrimSuffix(host, ".netlify.app")
		if !netlifyAccountSlug.MatchString(siteHost) {
			continue
		}
		return "https://" + host + netlifyFunctionPath, nil
	}
	return "", errors.New("netlify did not return a valid *.netlify.app site URL")
}
