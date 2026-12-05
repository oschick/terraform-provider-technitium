// Copyright (c) 2026 Alex Ackerman
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"errors"
	"testing"
)

// Setup helpers that bypass the provider still have to follow the transport
// the suite is running under. testacc-tls exports TECHNITIUM_SERVER_URL and
// TECHNITIUM_CACERT for exactly this, and a direct client that ignores them
// talks plaintext to 5380 in the middle of a TLS acceptance run.

func TestAcceptanceClientConfig_DefaultsToLocalPlainHTTP(t *testing.T) {
	t.Setenv("TECHNITIUM_SERVER_URL", "")
	t.Setenv("TECHNITIUM_CACERT", "")

	cfg := acceptanceClientConfig()

	if got, want := cfg.BaseURL, "http://127.0.0.1:5380"; got != want {
		t.Errorf("BaseURL = %q, want the docker-compose.test.yml endpoint %q", got, want)
	}
	if cfg.CACertFile != "" {
		t.Errorf("CACertFile = %q, want empty when no test CA is configured", cfg.CACertFile)
	}
}

func TestAcceptanceClientConfig_FollowsServerURLIntoTLS(t *testing.T) {
	t.Setenv("TECHNITIUM_SERVER_URL", "https://127.0.0.1:5443")
	t.Setenv("TECHNITIUM_CACERT", "")

	cfg := acceptanceClientConfig()

	if got, want := cfg.BaseURL, "https://127.0.0.1:5443"; got != want {
		t.Errorf("BaseURL = %q, want the TLS endpoint the suite exports, %q", got, want)
	}
}

func TestAcceptanceClientConfig_TrustsTestCAWhenExported(t *testing.T) {
	t.Setenv("TECHNITIUM_SERVER_URL", "https://127.0.0.1:5443")
	t.Setenv("TECHNITIUM_CACERT", "/repo/testdata/tls/ca.pem")

	cfg := acceptanceClientConfig()

	if got, want := cfg.CACertFile, "/repo/testdata/tls/ca.pem"; got != want {
		t.Errorf("CACertFile = %q, want the exported test CA %q", got, want)
	}
	if cfg.SkipTLSVerify {
		t.Error("SkipTLSVerify must stay false: the test CA is trusted explicitly, never by skipping verification")
	}
}

func TestAcceptanceClientConfig_CarriesAPIToken(t *testing.T) {
	t.Setenv("TECHNITIUM_API_TOKEN", "token-from-environment")

	cfg := acceptanceClientConfig()

	if got, want := cfg.Token, "token-from-environment"; got != want {
		t.Errorf("Token = %q, want %q", got, want)
	}
}

func TestSTIGURLFor(t *testing.T) {
	cases := []struct {
		name, scheme, server, override, want string
		wantErr, wantSkip                    bool
	}{
		{name: "default http", scheme: "http", want: "http://127.0.0.1:5380"},
		{name: "default https derives on loopback", scheme: "https", want: "https://127.0.0.1:5443"},
		{name: "https server, http derived on loopback", scheme: "http", server: "https://127.0.0.1:15443", want: "http://127.0.0.1:5380"},
		{name: "localhost derives", scheme: "https", server: "http://localhost:5380", want: "https://localhost:5443"},
		{name: "ipv6 loopback derives", scheme: "http", server: "https://[::1]:5443", want: "http://[::1]:5380"},
		{name: "matching scheme used as is", scheme: "https", server: "https://127.0.0.1:15443", want: "https://127.0.0.1:15443"},
		{name: "remote host is not derived", scheme: "http", server: "https://dns.example.com:5443", wantSkip: true},
		{name: "remote host, other scheme", scheme: "https", server: "http://10.0.0.5:5380", wantSkip: true},
		{name: "remote with override", scheme: "http", server: "https://dns.example.com:5443", override: "http://dns.example.com:5380", want: "http://dns.example.com:5380"},
		{name: "http override must be http", scheme: "http", server: "https://127.0.0.1:5443", override: "https://127.0.0.1:5380", wantErr: true},
		{name: "override without host", scheme: "http", override: "http://", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := stigURLFor(tc.scheme, tc.server, tc.override)
			switch {
			case tc.wantSkip:
				if !errors.Is(err, errSTIGSkip) {
					t.Fatalf("want skip, got %q, %v", got, err)
				}
			case tc.wantErr:
				if err == nil || errors.Is(err, errSTIGSkip) {
					t.Fatalf("want an error, got %q, %v", got, err)
				}
			default:
				if err != nil || got != tc.want {
					t.Fatalf("got %q, %v; want %q", got, err, tc.want)
				}
			}
		})
	}
}
