// Copyright (c) 2026 Alex Ackerman
// SPDX-License-Identifier: MPL-2.0

package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"strings"
	"time"
)

// MaxAppArchiveBytes caps a DNS App archive download.
const MaxAppArchiveBytes = 64 << 20

// App is an installed DNS App as /api/apps/list reports it.
type App struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// ErrAppNotFound is returned when a DNS App is not installed.
var ErrAppNotFound = errors.New("DNS App not installed")

// AppList returns the installed DNS Apps.
func (c *Client) AppList(ctx context.Context) ([]App, error) {
	resp, err := c.doGet(ctx, "/api/apps/list", nil)
	if err != nil {
		return nil, fmt.Errorf("listing DNS Apps: %w", err)
	}
	var out struct {
		Apps []App `json:"apps"`
	}
	if err := json.Unmarshal(resp.Response, &out); err != nil {
		return nil, fmt.Errorf("decoding DNS App list: %w", err)
	}
	return out.Apps, nil
}

// AppGet returns one installed DNS App by name.
func (c *Client) AppGet(ctx context.Context, name string) (*App, error) {
	apps, err := c.AppList(ctx)
	if err != nil {
		return nil, err
	}
	for i := range apps {
		if apps[i].Name == name {
			return &apps[i], nil
		}
	}
	return nil, ErrAppNotFound
}

// AppInstall uploads archive as a new DNS App through /api/apps/install.
func (c *Client) AppInstall(ctx context.Context, name string, archive []byte) error {
	return c.appUpload(ctx, "/api/apps/install", name, archive)
}

// AppUpdate uploads archive over the installed DNS App through /api/apps/update.
func (c *Client) AppUpdate(ctx context.Context, name string, archive []byte) error {
	return c.appUpload(ctx, "/api/apps/update", name, archive)
}

// AppConfigGet returns the config text of an installed DNS App.
func (c *Client) AppConfigGet(ctx context.Context, name string) (string, error) {
	resp, err := c.doGet(ctx, "/api/apps/config/get", url.Values{"name": {name}})
	if err != nil {
		return "", fmt.Errorf("reading DNS App config: %w", err)
	}
	var out struct {
		Config *string `json:"config"`
	}
	if err := json.Unmarshal(resp.Response, &out); err != nil {
		return "", fmt.Errorf("decoding DNS App config: %w", err)
	}
	if out.Config == nil {
		return "", nil
	}
	return *out.Config, nil
}

// AppConfigSet replaces the config text of an installed DNS App.
func (c *Client) AppConfigSet(ctx context.Context, name, config string) error {
	_, err := c.doPost(ctx, "/api/apps/config/set", url.Values{"name": {name}, "config": {config}})
	if err != nil {
		return fmt.Errorf("setting DNS App config: %w", err)
	}
	return nil
}

// AppUninstall removes an installed DNS App.
func (c *Client) AppUninstall(ctx context.Context, name string) error {
	_, err := c.doPost(ctx, "/api/apps/uninstall", url.Values{"name": {name}})
	if err != nil {
		return fmt.Errorf("uninstalling DNS App: %w", err)
	}
	return nil
}

// appUploadTimeout bounds one archive upload; the client's default timeout is
// sized for small API calls.
const appUploadTimeout = 5 * time.Minute

// CheckAppUpload reports an error when this client cannot upload a DNS App.
// The legacy token mode would have to put the token in the URL, so it is
// refused. Callers check it before downloading anything.
func (c *Client) CheckAppUpload() error {
	if c.legacyTokenAuth {
		return errors.New("DNS App upload is not supported with legacy_token_auth")
	}
	return nil
}

// appUpload sends archive as the multipart "file" part, with the name in the
// query string like the Technitium web console.
func (c *Client) appUpload(ctx context.Context, path, name string, archive []byte) error {
	if err := c.CheckAppUpload(); err != nil {
		return err
	}
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	hdr := textproto.MIMEHeader{}
	hdr.Set("Content-Disposition", `form-data; name="file"; filename="app.zip"`)
	hdr.Set("Content-Type", "application/zip")
	part, err := mw.CreatePart(hdr)
	if err != nil {
		return fmt.Errorf("building DNS App upload: %w", err)
	}
	if _, err := part.Write(archive); err != nil {
		return fmt.Errorf("building DNS App upload: %w", err)
	}
	if err := mw.Close(); err != nil {
		return fmt.Errorf("building DNS App upload: %w", err)
	}

	reqURL := c.baseURL + path + "?" + url.Values{"name": {name}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, &body)
	if err != nil {
		return redactRequestErr(path, err)
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+c.token)
	upload := *c.httpClient // same transport and redirect policy, longer timeout
	upload.Timeout = appUploadTimeout
	resp, err := upload.Do(req)
	if err != nil {
		return redactTransportErr(path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if _, err := c.parseResponse(resp); err != nil {
		return fmt.Errorf("uploading DNS App: %w", err)
	}
	return nil
}

// ValidateAppURL reports an error unless rawURL is an https URL with a host.
func ValidateAppURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" {
		return errors.New("DNS App url must be an https URL")
	}
	return nil
}

// NewAppDownloadClient is the HTTP client for archive downloads: it refuses
// redirects to anything but https.
func NewAppDownloadClient() *http.Client {
	return &http.Client{
		Timeout: 2 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			if !strings.EqualFold(req.URL.Scheme, "https") {
				return errors.New("refusing redirect to a non-https URL")
			}
			return nil
		},
	}
}

// DownloadAppArchive fetches rawURL over https with hc (the default client
// when nil) and returns the body only if its SHA-256 equals wantSHA256 (hex).
// It sends no credentials and refuses redirects to anything but https.
func DownloadAppArchive(ctx context.Context, hc *http.Client, rawURL, wantSHA256 string) ([]byte, error) {
	if err := ValidateAppURL(rawURL); err != nil {
		return nil, err
	}
	if hc == nil {
		hc = NewAppDownloadClient()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, redactRequestErr("DNS App download", err)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, redactTransportErr("DNS App download", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DNS App download from %s: HTTP status %d", redactURL(rawURL), resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxAppArchiveBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading DNS App download: %w", err)
	}
	if len(data) > MaxAppArchiveBytes {
		return nil, fmt.Errorf("DNS App archive exceeds %d bytes", MaxAppArchiveBytes)
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); !strings.EqualFold(got, wantSHA256) {
		return nil, fmt.Errorf("DNS App archive sha256 mismatch: expected %s, got %s", strings.ToLower(wantSHA256), got)
	}
	return data, nil
}
