// Copyright (c) 2026 Alex Ackerman
// SPDX-License-Identifier: MPL-2.0

package client

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

// Wire-format coverage for the zone access options added for issue #89 and
// the RFC 2136 dynamic-update options: the values must reach
// /api/zones/options/set unmodified.
func TestZoneOptionsSet_QueryAccessAndDynamicUpdateParams(t *testing.T) {
	var got url.Values
	srv := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/zones/options/set" {
			_ = r.ParseForm()
			got = r.PostForm
		}
		_, _ = fmt.Fprint(w, `{"status":"ok"}`)
	})

	c, err := NewClient(ClientConfig{BaseURL: srv.URL, Token: "test-token"})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	err = c.ZoneOptionsSet(context.Background(), "example.internal", map[string]string{
		"queryAccess":           "UseSpecifiedNetworkACL",
		"queryAccessNetworkACL": "10.0.0.0/8,192.0.2.7",
		"update":                "AllowZoneNameServersAndUseSpecifiedNetworkACL",
		"updateNetworkACL":      "10.0.0.0/16",
	})
	if err != nil {
		t.Fatalf("ZoneOptionsSet: %v", err)
	}

	want := map[string]string{
		"zone":                  "example.internal",
		"queryAccess":           "UseSpecifiedNetworkACL",
		"queryAccessNetworkACL": "10.0.0.0/8,192.0.2.7",
		"update":                "AllowZoneNameServersAndUseSpecifiedNetworkACL",
		"updateNetworkACL":      "10.0.0.0/16",
	}
	for k, v := range want {
		if got.Get(k) != v {
			t.Fatalf("param %q = %q, want %q (all params: %v)", k, got.Get(k), v, got)
		}
	}
}

// ZoneOptionsGet must surface the queryAccess / dynamicUpdate fields the
// server reports.
func TestZoneOptionsGet_ParsesAccessOptions(t *testing.T) {
	srv := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"status":"ok","response":{
			"name":"example.internal",
			"type":"Primary",
			"queryAccess":"UseSpecifiedNetworkACL",
			"queryAccessNetworkACL":["10.0.0.0/8","192.0.2.7"],
			"update":"AllowZoneNameServersAndUseSpecifiedNetworkACL",
			"updateNetworkACL":["10.0.0.0/16"]
		}}`)
	})

	c, err := NewClient(ClientConfig{BaseURL: srv.URL, Token: "test-token"})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	z, err := c.ZoneOptionsGet(context.Background(), "example.internal")
	if err != nil {
		t.Fatalf("ZoneOptionsGet: %v", err)
	}
	if z.QueryAccess != "UseSpecifiedNetworkACL" {
		t.Fatalf("QueryAccess = %q", z.QueryAccess)
	}
	if len(z.QueryAccessNetworkACL) != 2 || z.QueryAccessNetworkACL[1] != "192.0.2.7" {
		t.Fatalf("QueryAccessNetworkACL = %v", z.QueryAccessNetworkACL)
	}
	if z.Update != "AllowZoneNameServersAndUseSpecifiedNetworkACL" {
		t.Fatalf("Update = %q", z.Update)
	}
	if len(z.UpdateNetworkACL) != 1 || z.UpdateNetworkACL[0] != "10.0.0.0/16" {
		t.Fatalf("UpdateNetworkACL = %v", z.UpdateNetworkACL)
	}
}

// Secondary-family and Stub zones need their primaries at creation: the
// server performs the first transfer inside zones/create. Wire names differ
// from the read side (zoneTransferProtocol here, primaryZoneTransferProtocol
// on options/set and options/get) and were checked against a running server.
func TestZoneCreateWithOptions_SecondaryParams(t *testing.T) {
	var got url.Values
	srv := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		got = r.PostForm
		_, _ = fmt.Fprint(w, `{"status":"ok","response":{"domain":"home.example.com"}}`)
	})

	c, err := NewClient(ClientConfig{BaseURL: srv.URL, Token: "test-token"})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	_, err = c.ZoneCreateWithOptions(context.Background(), "home.example.com", "Secondary", false, ZoneCreateOptions{
		PrimaryNameServerAddresses: []string{"10.0.10.12", "10.0.10.13:5353"},
		ZoneTransferProtocol:       "Tls",
		TsigKeyName:                "dns01-dns02",
	})
	if err != nil {
		t.Fatalf("ZoneCreateWithOptions: %v", err)
	}

	want := map[string]string{
		"zone":                       "home.example.com",
		"type":                       "Secondary",
		"primaryNameServerAddresses": "10.0.10.12,10.0.10.13:5353",
		"zoneTransferProtocol":       "Tls",
		"tsigKeyName":                "dns01-dns02",
	}
	for k, v := range want {
		if got.Get(k) != v {
			t.Fatalf("param %q = %q, want %q (all params: %v)", k, got.Get(k), v, got)
		}
	}
}

// The zero value of ZoneCreateOptions must not add parameters, so existing
// callers (Primary, Forwarder) keep their exact wire format.
func TestZoneCreateWithOptions_ZeroValueAddsNothing(t *testing.T) {
	var got url.Values
	srv := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		got = r.PostForm
		_, _ = fmt.Fprint(w, `{"status":"ok","response":{"domain":"example.com"}}`)
	})

	c, err := NewClient(ClientConfig{BaseURL: srv.URL, Token: "test-token"})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := c.ZoneCreate(context.Background(), "example.com", "Primary", false); err != nil {
		t.Fatalf("ZoneCreate: %v", err)
	}
	for _, k := range []string{"primaryNameServerAddresses", "zoneTransferProtocol", "tsigKeyName"} {
		if got.Has(k) {
			t.Fatalf("param %q must not be sent for a plain create (all params: %v)", k, got)
		}
	}
}

// ZoneOptionsGet must surface the primaries and transfer protocol exactly as
// the server echoes them, including the normalisation it applies.
func TestZoneOptionsGet_ParsesPrimaryNameServers(t *testing.T) {
	srv := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"status":"ok","response":{
			"name":"home.example.com","type":"Secondary",
			"primaryNameServerAddresses":["10.0.10.12:853","[2001:db8::1]:853"],
			"primaryZoneTransferProtocol":"Tls",
			"primaryZoneTransferTsigKeyName":"dns01-dns02"}}`)
	})

	c, err := NewClient(ClientConfig{BaseURL: srv.URL, Token: "test-token"})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	z, err := c.ZoneOptionsGet(context.Background(), "home.example.com")
	if err != nil {
		t.Fatalf("ZoneOptionsGet: %v", err)
	}
	if len(z.PrimaryNameServerAddresses) != 2 ||
		z.PrimaryNameServerAddresses[0] != "10.0.10.12:853" ||
		z.PrimaryNameServerAddresses[1] != "[2001:db8::1]:853" {
		t.Fatalf("PrimaryNameServerAddresses = %v", z.PrimaryNameServerAddresses)
	}
	if z.PrimaryZoneTransferProtocol != "Tls" {
		t.Fatalf("PrimaryZoneTransferProtocol = %q, want Tls", z.PrimaryZoneTransferProtocol)
	}
}

// zoneOptionsFake records the options/set and options/get calls in order and
// models the server's non-atomic SetZoneOptions: update mode and ACL take
// effect before the security policies are validated.
type zoneOptionsFake struct {
	calls    []string // "set:<sorted param names>" or "get"
	update   string
	acl      string
	policies string // wire format as FormatUpdateSecurityPolicies
	reject   bool   // reject any updateSecurityPolicies
	dropPol  bool   // accept but silently not store the policies
}

func (f *zoneOptionsFake) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		switch r.URL.Path {
		case "/api/zones/options/set":
			names := []string{}
			for _, k := range []string{"update", "updateNetworkACL", "updateSecurityPolicies", "queryAccess"} {
				if r.PostForm.Has(k) {
					names = append(names, k)
				}
			}
			f.calls = append(f.calls, "set:"+strings.Join(names, ","))
			if v := r.PostForm.Get("update"); v != "" {
				f.update = v
			}
			if v := r.PostForm.Get("updateNetworkACL"); v != "" {
				f.acl = v
			}
			if v, ok := r.PostForm["updateSecurityPolicies"]; ok {
				if f.reject {
					_, _ = fmt.Fprint(w, `{"status":"error","errorMessage":"domain must be part of the current zone"}`)
					return
				}
				if !f.dropPol {
					f.policies = v[0]
				}
			}
			_, _ = fmt.Fprint(w, `{"status":"ok"}`)
		case "/api/zones/options/get":
			f.calls = append(f.calls, "get")
			pols := []UpdateSecurityPolicy{}
			if f.policies != "" && f.policies != "false" {
				cells := strings.Split(f.policies, "|")
				for i := 0; i+2 < len(cells); i += 3 {
					pols = append(pols, UpdateSecurityPolicy{TsigKeyName: cells[i], Domain: cells[i+1], AllowedTypes: strings.Split(cells[i+2], ",")})
				}
			}
			b, _ := json.Marshal(map[string]any{"status": "ok", "response": map[string]any{
				"name": "example.internal", "type": "Primary", "update": f.update, "updateSecurityPolicies": pols,
			}})
			_, _ = w.Write(b)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}
}

func newFakeClient(t *testing.T, f *zoneOptionsFake) *Client {
	t.Helper()
	srv := newTestServer(t, f.handler(t))
	c, err := NewClient(ClientConfig{BaseURL: srv.URL, Token: "test-token"})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c
}

const openPolicyOpts = "AllowZoneNameServersAndUseSpecifiedNetworkACL"

// The policies must be effective, and confirmed, before the mode and ACL
// open the zone.
func TestZoneOptionsSet_PoliciesBeforeOpeningUpdate(t *testing.T) {
	f := &zoneOptionsFake{update: "Deny"}
	c := newFakeClient(t, f)
	err := c.ZoneOptionsSet(context.Background(), "example.internal", map[string]string{
		"update":                 openPolicyOpts,
		"updateNetworkACL":       "10.0.0.0/16",
		"updateSecurityPolicies": "k1|example.internal|TXT,A",
		"queryAccess":            "Allow",
	})
	if err != nil {
		t.Fatalf("ZoneOptionsSet: %v", err)
	}
	want := []string{"set:updateSecurityPolicies,queryAccess", "get", "set:update,updateNetworkACL"}
	if !reflect.DeepEqual(f.calls, want) {
		t.Fatalf("calls = %v, want %v", f.calls, want)
	}
	if f.update != openPolicyOpts || f.acl != "10.0.0.0/16" {
		t.Fatalf("zone not opened: update=%q acl=%q", f.update, f.acl)
	}
}

// A rejected policy must leave the zone closed.
func TestZoneOptionsSet_RejectedPolicyLeavesZoneClosed(t *testing.T) {
	f := &zoneOptionsFake{update: "Deny", reject: true}
	c := newFakeClient(t, f)
	err := c.ZoneOptionsSet(context.Background(), "example.internal", map[string]string{
		"update":                 openPolicyOpts,
		"updateNetworkACL":       "10.0.0.0/16",
		"updateSecurityPolicies": "k1|other.example|TXT",
	})
	if err == nil {
		t.Fatal("expected an error")
	}
	if f.update != "Deny" || f.acl != "" {
		t.Fatalf("zone opened despite rejection: update=%q acl=%q", f.update, f.acl)
	}
}

// A policy the server accepted but did not store must also keep the zone
// closed.
func TestZoneOptionsSet_PolicyMismatchOnReadBackLeavesZoneClosed(t *testing.T) {
	f := &zoneOptionsFake{update: "Deny", dropPol: true}
	c := newFakeClient(t, f)
	err := c.ZoneOptionsSet(context.Background(), "example.internal", map[string]string{
		"update":                 openPolicyOpts,
		"updateSecurityPolicies": "k1|example.internal|TXT",
	})
	if err == nil {
		t.Fatal("expected an error")
	}
	if f.update != "Deny" {
		t.Fatalf("zone opened despite mismatch: update=%q", f.update)
	}
}

// The server sorts the types and may change case; the read-back comparison
// ignores both, and an empty policy set ("false") matches an empty list.
func TestZoneOptionsSet_ReadBackComparisonIsNormalised(t *testing.T) {
	f := &zoneOptionsFake{update: "Deny"}
	c := newFakeClient(t, f)
	err := c.ZoneOptionsSet(context.Background(), "example.internal", map[string]string{
		"update":                 openPolicyOpts,
		"updateSecurityPolicies": "K1|Example.Internal|TXT,A|k2|*.example.internal|A",
	})
	if err != nil {
		t.Fatalf("ZoneOptionsSet: %v", err)
	}
}

// Closing the zone must not wait for the policy change: a single call, which
// the server applies mode first.
func TestZoneOptionsSet_DenyIsASingleCall(t *testing.T) {
	f := &zoneOptionsFake{update: openPolicyOpts, acl: "10.0.0.0/16", policies: "k1|example.internal|TXT"}
	c := newFakeClient(t, f)
	err := c.ZoneOptionsSet(context.Background(), "example.internal", map[string]string{
		"update":                 "Deny",
		"updateNetworkACL":       "false",
		"updateSecurityPolicies": "false",
	})
	if err != nil {
		t.Fatalf("ZoneOptionsSet: %v", err)
	}
	if want := []string{"set:update,updateNetworkACL,updateSecurityPolicies"}; !reflect.DeepEqual(f.calls, want) {
		t.Fatalf("calls = %v, want %v", f.calls, want)
	}
}

// Without a policy, or without a mode or ACL to open, nothing changes: one
// call as before.
func TestZoneOptionsSet_SingleCallWhenNothingToOrder(t *testing.T) {
	for name, opts := range map[string]map[string]string{
		"no policy":         {"update": openPolicyOpts, "updateNetworkACL": "10.0.0.0/16"},
		"policy only":       {"updateSecurityPolicies": "k1|example.internal|TXT"},
		"unrelated options": {"queryAccess": "Allow"},
	} {
		t.Run(name, func(t *testing.T) {
			f := &zoneOptionsFake{update: "Deny"}
			c := newFakeClient(t, f)
			if err := c.ZoneOptionsSet(context.Background(), "example.internal", opts); err != nil {
				t.Fatalf("ZoneOptionsSet: %v", err)
			}
			if len(f.calls) != 1 {
				t.Fatalf("calls = %v, want one set call", f.calls)
			}
		})
	}
}

// Clearing the policies while narrowing the mode must be one call: policies
// first would leave the old, wider mode without TSIG enforcement.
func TestZoneOptionsSet_ClearingPoliciesIsASingleCall(t *testing.T) {
	f := &zoneOptionsFake{update: "Allow", policies: "k1|example.internal|TXT"}
	c := newFakeClient(t, f)
	err := c.ZoneOptionsSet(context.Background(), "example.internal", map[string]string{
		"update":                 "UseSpecifiedNetworkACL",
		"updateNetworkACL":       "10.0.0.0/16",
		"updateSecurityPolicies": "false",
	})
	if err != nil {
		t.Fatalf("ZoneOptionsSet: %v", err)
	}
	if want := []string{"set:update,updateNetworkACL,updateSecurityPolicies"}; !reflect.DeepEqual(f.calls, want) {
		t.Fatalf("calls = %v, want %v", f.calls, want)
	}
}

// The mode comparison is case-insensitive, as on the server.
func TestZoneOptionsSet_DenyIsCaseInsensitive(t *testing.T) {
	f := &zoneOptionsFake{update: openPolicyOpts, reject: true}
	c := newFakeClient(t, f)
	_ = c.ZoneOptionsSet(context.Background(), "example.internal", map[string]string{
		"update":                 "deny",
		"updateSecurityPolicies": "k1|example.internal|TXT",
	})
	if want := []string{"set:update,updateSecurityPolicies"}; !reflect.DeepEqual(f.calls, want) {
		t.Fatalf("calls = %v, want %v", f.calls, want)
	}
}

// A failing read-back or second call surfaces as an error and never skips
// ahead.
func TestZoneOptionsSet_SecondCallFailureIsReported(t *testing.T) {
	var calls []string
	srv := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		calls = append(calls, r.URL.Path)
		switch {
		case r.URL.Path == "/api/zones/options/get":
			_, _ = fmt.Fprint(w, `{"status":"ok","response":{"name":"example.internal","type":"Primary","updateSecurityPolicies":[{"tsigKeyName":"k1","domain":"example.internal","allowedTypes":["TXT"]}]}}`)
		case r.PostForm.Has("update"):
			_, _ = fmt.Fprint(w, `{"status":"error","errorMessage":"bad acl"}`)
		default:
			_, _ = fmt.Fprint(w, `{"status":"ok"}`)
		}
	})
	c, err := NewClient(ClientConfig{BaseURL: srv.URL, Token: "test-token"})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	err = c.ZoneOptionsSet(context.Background(), "example.internal", map[string]string{
		"update":                 openPolicyOpts,
		"updateSecurityPolicies": "k1|example.internal|TXT",
	})
	if err == nil || !strings.Contains(err.Error(), "bad acl") {
		t.Fatalf("err = %v, want the second call's error", err)
	}
	if len(calls) != 3 {
		t.Fatalf("calls = %v", calls)
	}
}
