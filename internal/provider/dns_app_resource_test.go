// Copyright (c) 2026 Alex Ackerman
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/darkhonor/terraform-provider-technitium/internal/client"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

// fakeTechnitium counts the upload calls and reports one installed app, or
// none when version is empty.
func fakeTechnitium(t *testing.T, version string, uploads *atomic.Int32) *client.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/apps/install", "/api/apps/update":
			uploads.Add(1)
			_, _ = fmt.Fprint(w, `{"status":"ok"}`)
		case "/api/apps/uninstall":
			if version == "" {
				_, _ = fmt.Fprint(w, `{"status":"error","errorMessage":"No such app"}`)
				return
			}
			_, _ = fmt.Fprint(w, `{"status":"ok"}`)
		case "/api/apps/list":
			if version == "" {
				_, _ = fmt.Fprint(w, `{"status":"ok","response":{"apps":[]}}`)
				return
			}
			_, _ = fmt.Fprintf(w, `{"status":"ok","response":{"apps":[{"name":"Demo App","version":%q}]}}`, version)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	c, err := client.NewClient(client.ClientConfig{BaseURL: srv.URL, Token: "t"})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func appModel(url, sum string) DNSAppResourceModel {
	return DNSAppResourceModel{
		Name:    types.StringValue("Demo App"),
		Version: types.StringValue("2.0"),
		URL:     types.StringValue(url),
		SHA256:  types.StringValue(sum),
	}
}

func TestDNSApp_ChecksumMismatchFailsBeforeUpload(t *testing.T) {
	archive := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("not the pinned archive"))
	}))
	defer archive.Close()
	var uploads atomic.Int32
	c := fakeTechnitium(t, "2.0", &uploads)

	err := applyDNSApp(context.Background(), c, archive.Client(), appModel(archive.URL, strings.Repeat("0", 64)), false)
	if err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("want a sha256 mismatch error, got %v", err)
	}
	if n := uploads.Load(); n != 0 {
		t.Fatalf("the server got %d upload(s) after a checksum mismatch", n)
	}
}

func TestDNSApp_VerifiedArchiveIsUploaded(t *testing.T) {
	body := []byte("pinned archive")
	sum := sha256.Sum256(body)
	archive := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}))
	defer archive.Close()
	var uploads atomic.Int32
	c := fakeTechnitium(t, "2.0", &uploads)

	// Upper-case hex is accepted.
	err := applyDNSApp(context.Background(), c, archive.Client(), appModel(archive.URL, strings.ToUpper(hex.EncodeToString(sum[:]))), true)
	if err != nil {
		t.Fatal(err)
	}
	if n := uploads.Load(); n != 1 {
		t.Fatalf("want 1 upload, got %d", n)
	}
}

func TestDNSApp_NonHTTPSURLRejected(t *testing.T) {
	var hits atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
	}))
	defer plain.Close()
	var uploads atomic.Int32
	c := fakeTechnitium(t, "2.0", &uploads)

	for _, u := range []string{plain.URL, "ftp://example.com/a.zip", "file:///etc/passwd", "//example.com/a.zip", ""} {
		err := applyDNSApp(context.Background(), c, nil, appModel(u, strings.Repeat("0", 64)), false)
		if err == nil || !strings.Contains(err.Error(), "https") {
			t.Errorf("url %q: want an https error, got %v", u, err)
		}
	}
	if hits.Load() != 0 || uploads.Load() != 0 {
		t.Fatalf("a rejected URL must cause no request: download hits %d, uploads %d", hits.Load(), uploads.Load())
	}
}

func TestDNSApp_RedirectToHTTPRefused(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("x"))
	}))
	defer plain.Close()
	archive := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL, http.StatusFound)
	}))
	defer archive.Close()

	// The default client trusts only system roots, so put its redirect policy
	// on the test server's client.
	hc := archive.Client()
	hc.CheckRedirect = client.NewAppDownloadClient().CheckRedirect
	_, err := client.DownloadAppArchive(context.Background(), hc, archive.URL, strings.Repeat("0", 64))
	if err == nil || !strings.Contains(err.Error(), "non-https") {
		t.Fatalf("a redirect to plain http must fail, got %v", err)
	}
}

func TestDNSApp_VersionMismatchAfterUploadFails(t *testing.T) {
	body := []byte("pinned archive")
	sum := sha256.Sum256(body)
	archive := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}))
	defer archive.Close()
	var uploads atomic.Int32
	c := fakeTechnitium(t, "1.0", &uploads) // server keeps reporting 1.0

	err := applyDNSApp(context.Background(), c, archive.Client(), appModel(archive.URL, hex.EncodeToString(sum[:])), true)
	if err == nil || !strings.Contains(err.Error(), "installed version") {
		t.Fatalf("want a version error, got %v", err)
	}
}

// archiveServer serves a fixed archive over TLS and returns its URL, sha256 and client.
func archiveServer(t *testing.T) (string, string, *http.Client) {
	t.Helper()
	body := []byte("pinned archive")
	sum := sha256.Sum256(body)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, hex.EncodeToString(sum[:]), srv.Client()
}

func TestDNSApp_CreateOnInstalledAppFailsWithoutUpload(t *testing.T) {
	url, sum, hc := archiveServer(t)
	var uploads atomic.Int32
	c := fakeTechnitium(t, "2.0", &uploads)

	_, err := createDNSApp(context.Background(), c, hc, appModel(url, sum))
	if err == nil || !strings.Contains(err.Error(), "already installed") || !strings.Contains(err.Error(), "import") {
		t.Fatalf("want an already-installed/import error, got %v", err)
	}
	if uploads.Load() != 0 {
		t.Fatal("create must not upload over an installed app")
	}
}

func TestDNSApp_CreateInstallsMissingApp(t *testing.T) {
	url, sum, hc := archiveServer(t)
	var uploads atomic.Int32
	c := fakeTechnitium(t, "", &uploads)
	// The fake keeps reporting no app, so the post-upload read fails; only the upload is checked.
	_, err := createDNSApp(context.Background(), c, hc, appModel(url, sum))
	if uploads.Load() != 1 {
		t.Fatalf("want 1 upload, got %d (err %v)", uploads.Load(), err)
	}
}

func TestDNSApp_UpdateDecisions(t *testing.T) {
	url, sum, hc := archiveServer(t)
	other := strings.Repeat("a", 64)
	cases := []struct {
		name        string
		installed   string
		priorSHA    types.String
		planSHA     string
		wantUploads int32
		wantErr     bool
	}{
		{"same version, same sha256", "2.0", types.StringValue(sum), sum, 0, false},
		{"same version, changed sha256 uploads", "2.0", types.StringValue(other), sum, 1, false},
		{"post-import null sha256 uploads nothing", "2.0", types.StringNull(), sum, 0, false},
		{"other installed version uploads", "1.0", types.StringValue(sum), sum, 1, true}, // fake keeps reporting 1.0
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var uploads atomic.Int32
			c := fakeTechnitium(t, tc.installed, &uploads)
			prior := appModel(url+"?old=1", tc.priorSHA.ValueString())
			prior.SHA256 = tc.priorSHA
			err := updateDNSApp(context.Background(), c, hc, appModel(url, tc.planSHA), prior)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if uploads.Load() != tc.wantUploads {
				t.Fatalf("uploads = %d, want %d", uploads.Load(), tc.wantUploads)
			}
		})
	}
}

func TestDNSApp_DeleteOfGoneAppSucceeds(t *testing.T) {
	var uploads atomic.Int32
	c := fakeTechnitium(t, "", &uploads)
	if err := deleteDNSApp(context.Background(), c, "Demo App"); err != nil {
		t.Fatalf("deleting an app that is gone must succeed: %v", err)
	}
}

func TestDNSApp_LegacyAuthRefusedBeforeDownload(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	c, err := client.NewClient(client.ClientConfig{BaseURL: "http://127.0.0.1:1", Token: "t", LegacyTokenAuth: true})
	if err != nil {
		t.Fatal(err)
	}
	err = applyDNSApp(context.Background(), c, srv.Client(), appModel(srv.URL, strings.Repeat("0", 64)), false)
	if err == nil || !strings.Contains(err.Error(), "legacy_token_auth") || hits.Load() != 0 {
		t.Fatalf("want a legacy_token_auth error with no download, got %v (download hits %d)", err, hits.Load())
	}
}

// fakeAppConfig serves one installed app's config and records the config
// writes. Uploads count in uploads; live starts as the server-held config.
type fakeAppConfig struct {
	live    string
	sets    atomic.Int32
	gets    atomic.Int32
	uploads atomic.Int32
	lastSet string
	missing bool // the app is not installed until an install upload
	setFail bool // config/set answers with an error
}

func (f *fakeAppConfig) client(t *testing.T) *client.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/apps/list":
			if f.missing {
				_, _ = fmt.Fprint(w, `{"status":"ok","response":{"apps":[]}}`)
				return
			}
			_, _ = fmt.Fprint(w, `{"status":"ok","response":{"apps":[{"name":"Demo App","version":"2.0"}]}}`)
		case "/api/apps/install", "/api/apps/update":
			f.uploads.Add(1)
			f.missing = false
			f.live = "" // an upload resets the config
			_, _ = fmt.Fprint(w, `{"status":"ok"}`)
		case "/api/apps/config/get":
			f.gets.Add(1)
			b, _ := json.Marshal(f.live)
			_, _ = fmt.Fprintf(w, `{"status":"ok","response":{"config":%s}}`, b)
		case "/api/apps/config/set":
			_ = r.ParseForm()
			if r.PostForm.Get("name") != "Demo App" {
				http.Error(w, "bad name", http.StatusBadRequest)
				return
			}
			if f.setFail {
				_, _ = fmt.Fprint(w, `{"status":"error","errorMessage":"config rejected"}`)
				return
			}
			f.sets.Add(1)
			f.lastSet = r.PostForm.Get("config")
			f.live = f.lastSet
			_, _ = fmt.Fprint(w, `{"status":"ok"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	c, err := client.NewClient(client.ClientConfig{BaseURL: srv.URL, Token: "t"})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestDNSApp_ConfigUnmanagedTouchesNothing(t *testing.T) {
	url, sum, hc := archiveServer(t)
	f := &fakeAppConfig{live: `{"a":1}`}
	c := f.client(t)
	m := appModel(url, sum) // Config zero value is null
	if err := updateDNSApp(context.Background(), c, hc, m, m); err != nil {
		t.Fatal(err)
	}
	if f.gets.Load() != 0 || f.sets.Load() != 0 {
		t.Fatalf("unmanaged config was touched: gets=%d sets=%d", f.gets.Load(), f.sets.Load())
	}
}

func TestDNSApp_ConfigWrittenAfterUploadEvenWhenUnchanged(t *testing.T) {
	url, sum, hc := archiveServer(t)
	f := &fakeAppConfig{live: `{"useInMemoryDb":true}`}
	c := f.client(t)
	m := appModel(url, sum)
	m.Config = types.StringValue(`{"useInMemoryDb":true}`)
	// a changed pin forces an upload, which resets the config on the fake
	prior := appModel(url, strings.Repeat("a", 64))
	prior.Config = m.Config
	if err := updateDNSApp(context.Background(), c, hc, m, prior); err != nil {
		t.Fatal(err)
	}
	if f.uploads.Load() == 0 || f.lastSet != `{"useInMemoryDb":true}` || f.live != f.lastSet {
		t.Fatalf("config not re-applied after upload: uploads=%d lastSet=%q live=%q", f.uploads.Load(), f.lastSet, f.live)
	}
}

func TestDNSApp_ConfigWrittenOnlyWhenPlanDiffersFromState(t *testing.T) {
	url, sum, hc := archiveServer(t)
	f := &fakeAppConfig{}
	c := f.client(t)
	prior := appModel(url, sum)
	prior.Config = types.StringValue("{\n  \"b\": [1, 2],\n  \"a\": true\n}")
	plan := prior
	plan.Config = types.StringValue(`{"a":true,"b":[1,2]}`)
	if err := updateDNSApp(context.Background(), c, hc, plan, prior); err != nil {
		t.Fatal(err)
	}
	if f.sets.Load() != 0 {
		t.Fatalf("a reformatted but equal config was rewritten")
	}
	plan.Config = types.StringValue(`{"a":false,"b":[1,2]}`)
	if err := updateDNSApp(context.Background(), c, hc, plan, prior); err != nil {
		t.Fatal(err)
	}
	if f.sets.Load() != 1 || f.lastSet != `{"a":false,"b":[1,2]}` {
		t.Fatalf("changed config not written verbatim: sets=%d last=%q", f.sets.Load(), f.lastSet)
	}
}

func TestDNSApp_CreateAppliesConfig(t *testing.T) {
	url, sum, hc := archiveServer(t)
	f := &fakeAppConfig{missing: true}
	c := f.client(t)
	plan := appModel(url, sum)
	plan.Config = types.StringValue(`{"useInMemoryDb":true}`)
	installed, err := createDNSApp(context.Background(), c, hc, plan)
	if err != nil || !installed {
		t.Fatalf("installed=%v err=%v", installed, err)
	}
	if f.uploads.Load() != 1 || f.sets.Load() != 1 || f.lastSet != `{"useInMemoryDb":true}` {
		t.Fatalf("uploads=%d sets=%d lastSet=%q", f.uploads.Load(), f.sets.Load(), f.lastSet)
	}
}

func TestDNSApp_CreateReportsInstalledWhenConfigFails(t *testing.T) {
	url, sum, hc := archiveServer(t)
	f := &fakeAppConfig{missing: true, setFail: true}
	c := f.client(t)
	plan := appModel(url, sum)
	plan.Config = types.StringValue(`{"x":1}`)
	installed, err := createDNSApp(context.Background(), c, hc, plan)
	if err == nil || !installed {
		t.Fatalf("want installed=true with an error, got installed=%v err=%v", installed, err)
	}
}

func TestDNSApp_RefreshConfig(t *testing.T) {
	f := &fakeAppConfig{live: "{\n  \"a\": 1\n}"}
	c := f.client(t)
	ctx := context.Background()

	got, err := refreshDNSAppConfig(ctx, c, "Demo App", types.StringNull())
	if err != nil || !got.IsNull() || f.gets.Load() != 0 {
		t.Fatalf("unmanaged: got=%v err=%v gets=%d", got, err, f.gets.Load())
	}
	got, err = refreshDNSAppConfig(ctx, c, "Demo App", types.StringValue(`{"a":1}`))
	if err != nil || got.ValueString() != `{"a":1}` {
		t.Fatalf("equal config must keep the state spelling: got=%v err=%v", got, err)
	}
	got, err = refreshDNSAppConfig(ctx, c, "Demo App", types.StringValue(`{"a":2}`))
	if err != nil || got.ValueString() != f.live {
		t.Fatalf("drift must replace state with the live text: got=%v err=%v", got, err)
	}
}

func TestDNSApp_ConfigsEqual(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{`{"a":1}`, "{ \"a\" : 1 }", true},
		{`{"a":1}`, `{"a":2}`, false},
		{"plain", "plain", true},
		{"plain", "other", false},
		{`{"a":1}`, "plain", false},
	}
	for _, tc := range cases {
		if got := configsEqual(tc.a, tc.b); got != tc.want {
			t.Errorf("configsEqual(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

// The Query Logs app from the pinned URL and sha256: install, read the
// version, update in place is a no-op for the same version, then uninstall.
// URL, sha256 and version come from the environment, so the pin lives in one place.
func TestAccDNSAppResource_queryLogs(t *testing.T) {
	url := os.Getenv("TECHNITIUM_TEST_APP_URL")
	sum := os.Getenv("TECHNITIUM_TEST_APP_SHA256")
	version := os.Getenv("TECHNITIUM_TEST_APP_VERSION")
	if url == "" || sum == "" || version == "" {
		t.Skip("set TECHNITIUM_TEST_APP_URL, TECHNITIUM_TEST_APP_SHA256 and TECHNITIUM_TEST_APP_VERSION to the pinned Query Logs app")
	}
	const res = "technitium_dns_app.test"
	cfg := testAccProviderHCL() + fmt.Sprintf(`
resource "technitium_dns_app" "test" {
  name    = "Query Logs (Sqlite)"
  version = %q
  url     = %q
  sha256  = %q
}
`, version, url, sum)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             checkDNSAppUninstalled("Query Logs (Sqlite)"),
		Steps: []resource.TestStep{
			{
				Config: cfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(res, "id", "Query Logs (Sqlite)"),
					resource.TestCheckResourceAttr(res, "version", version),
				),
			},
			{
				// Same version, other url: an update in place that leaves the server untouched.
				Config: strings.Replace(cfg, url, url+"?pin=1", 1),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(res, "url", url+"?pin=1"),
					resource.TestCheckResourceAttr(res, "version", version),
				),
			},
			{
				// A config on the app, then an empty plan: Technitium's reformatting must not show as a diff.
				Config: strings.Replace(cfg, "sha256  = ", "config  = jsonencode({ useInMemoryDb = true })\n  sha256  = ", 1),
				Check:  resource.TestCheckResourceAttr(res, "config", `{"useInMemoryDb":true}`),
			},
			{
				// A config the app rejects fails the apply and leaves the previous config in place.
				Config:      strings.Replace(cfg, "sha256  = ", "config  = jsonencode({ maxQueueSize = \"x\" })\n  sha256  = ", 1),
				ExpectError: regexp.MustCompile(`(?s)Error updating DNS App`),
			},
			{
				// The valid config applies again and plans empty: the live config stayed the valid one.
				Config: strings.Replace(cfg, "sha256  = ", "config  = jsonencode({ useInMemoryDb = true })\n  sha256  = ", 1),
				Check:  resource.TestCheckResourceAttr(res, "config", `{"useInMemoryDb":true}`),
			},
			{
				ResourceName:            res,
				ImportState:             true,
				ImportStateId:           "Query Logs (Sqlite)",
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"url", "sha256", "config"},
			},
		},
	})
}

func checkDNSAppUninstalled(name string) resource.TestCheckFunc {
	return func(_ *terraform.State) error {
		c, err := client.NewClient(acceptanceClientConfig())
		if err != nil {
			return err
		}
		_, err = c.AppGet(context.Background(), name)
		if errors.Is(err, client.ErrAppNotFound) {
			return nil
		}
		if err == nil {
			return fmt.Errorf("DNS App %q is still installed after destroy", name)
		}
		return fmt.Errorf("checking DNS App %q after destroy: %w", name, err)
	}
}
