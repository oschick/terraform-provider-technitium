// Copyright (c) 2026 Alex Ackerman
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/darkhonor/terraform-provider-technitium/internal/client"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

// fakeTechnitium counts the upload calls and reports one installed app.
func fakeTechnitium(t *testing.T, version string, uploads *atomic.Int32) *client.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/apps/install", "/api/apps/update":
			uploads.Add(1)
			_, _ = fmt.Fprint(w, `{"status":"ok"}`)
		case "/api/apps/list":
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
				ResourceName:            res,
				ImportState:             true,
				ImportStateId:           "Query Logs (Sqlite)",
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"url", "sha256"},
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
		if _, err := c.AppGet(context.Background(), name); err == nil {
			return fmt.Errorf("DNS App %q is still installed after destroy", name)
		}
		return nil
	}
}
