// Copyright (c) 2026 Alex Ackerman
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/darkhonor/terraform-provider-technitium/internal/client"
)

// defaultAcceptanceHost is the plain-HTTP endpoint published by
// docker-compose.test.yml. It is only the fallback: under the TLS suite the
// endpoint comes from TECHNITIUM_SERVER_URL instead.
const defaultAcceptanceHost = "http://127.0.0.1:5380"

// acceptanceClientConfig builds the client configuration for test setup that
// bypasses the provider and calls the API directly.
//
// It resolves the endpoint and CA the same way the rest of the suite does, so
// a direct client follows whichever transport the run is using. testacc-tls
// exports TECHNITIUM_SERVER_URL and TECHNITIUM_CACERT; without honouring
// them, setup would talk plaintext to 5380 during a TLS acceptance run (#110).
//
// SkipTLSVerify is deliberately left false. The generated test CA is trusted
// explicitly via CACertFile, never by disabling verification.
func acceptanceClientConfig() client.ClientConfig {
	cfg := client.ClientConfig{
		BaseURL: defaultAcceptanceHost,
		Token:   testAccAPIToken(),
	}
	if serverURL := os.Getenv("TECHNITIUM_SERVER_URL"); serverURL != "" {
		cfg.BaseURL = serverURL
	}
	if caCert := os.Getenv("TECHNITIUM_CACERT"); caCert != "" {
		cfg.CACertFile = caCert
	}
	return cfg
}

// shouldRunAcceptance reports whether acceptance work may talk to a live
// server. This is the same signal resource.Test honours, hoisted so that test
// setup performed before resource.Test is gated identically.
func shouldRunAcceptance() bool {
	return os.Getenv("TF_ACC") != ""
}

// skipUnlessAcceptance skips the calling test unless acceptance testing is
// enabled. Call this before any live API call, including setup that runs
// ahead of resource.Test.
func skipUnlessAcceptance(t *testing.T) {
	t.Helper()
	if !shouldRunAcceptance() {
		t.Skip("acceptance test: set TF_ACC=1 and run against a Technitium test server (see GNUmakefile testacc targets)")
	}
}

// errSTIGSkip means the STIG transport URL cannot be derived safely.
var errSTIGSkip = errors.New("cannot derive the endpoint")

// stigURLFor returns the endpoint with the wanted scheme ("http" or "https")
// for the STIG transport tests. override is the explicit URL for that scheme.
//
//   - An override must have the wanted scheme and a host, else it is rejected.
//   - Without one, serverURL (default: the compose endpoint) is used as is when
//     it already has the scheme.
//   - Otherwise the other scheme's endpoint is derived on the same host and
//     Technitium's compose port (5380 or 5443), but only for a loopback host:
//     the API token must not go to a guessed port on a remote host. For any
//     other host it returns errSTIGSkip.
func stigURLFor(scheme, serverURL, override string) (string, error) {
	if override != "" {
		u, err := url.Parse(override)
		if err != nil || !strings.EqualFold(u.Scheme, scheme) || u.Hostname() == "" {
			return "", fmt.Errorf("the %s override must be a %s:// URL with a host", scheme, scheme)
		}
		return override, nil
	}
	if serverURL == "" {
		serverURL = defaultAcceptanceHost
	}
	u, err := url.Parse(serverURL)
	if err != nil || u.Hostname() == "" {
		return "", fmt.Errorf("TECHNITIUM_SERVER_URL is not a URL with a host")
	}
	if strings.EqualFold(u.Scheme, scheme) {
		return u.String(), nil
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); !(strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback())) {
		return "", errSTIGSkip
	}
	port := "5380"
	if scheme == "https" {
		port = "5443"
	}
	return scheme + "://" + net.JoinHostPort(host, port), nil
}

// stigURL resolves the STIG transport endpoint for the test, skipping when it
// cannot be derived and failing on a bad override.
func stigURL(t *testing.T, scheme string) string {
	t.Helper()
	override := os.Getenv("TECHNITIUM_SERVER_" + strings.ToUpper(scheme) + "_URL")
	got, err := stigURLFor(scheme, os.Getenv("TECHNITIUM_SERVER_URL"), override)
	if errors.Is(err, errSTIGSkip) {
		t.Skipf("TECHNITIUM_SERVER_URL is not a loopback address: set TECHNITIUM_SERVER_%s_URL to the server's %s endpoint", strings.ToUpper(scheme), scheme)
	}
	if err != nil {
		t.Fatal(err)
	}
	return got
}
