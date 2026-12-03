// Copyright (c) 2026 Alex Ackerman
// SPDX-License-Identifier: MPL-2.0

package client

import (
	"context"
	"testing"
)

func TestPermissionsSetGroups_EmptyEncodesAsEmptyStringAndFiltersForcedGroups(t *testing.T) {
	srv, got := captureServer(t)
	c, err := NewClient(ClientConfig{BaseURL: srv.URL, Token: "t"})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	// Only forced groups: nothing is left to send, so the table is cleared with "".
	_, err = c.PermissionsSetGroups(context.Background(), "Zones", []GroupPermission{
		{Name: "Administrators", CanView: true},
		{Name: "dns administrators", CanView: true},
	})
	if err != nil {
		t.Fatalf("PermissionsSetGroups: %v", err)
	}
	// DHCP Administrators is only forced on DhcpServer, so it is sent on Zones.
	_, err = c.PermissionsSetGroups(context.Background(), "Zones", []GroupPermission{
		{Name: "Everyone", CanView: true},
		{Name: "DHCP Administrators", CanModify: true},
		{Name: "Administrators"},
	})
	if err != nil {
		t.Fatalf("PermissionsSetGroups: %v", err)
	}

	if len(*got) != 2 {
		t.Fatalf("got %d requests, want 2", len(*got))
	}
	first := (*got)[0]
	if first.path != "/api/admin/permissions/set" || first.method != "POST" {
		t.Errorf("unexpected request %s %s", first.method, first.path)
	}
	if vals, ok := first.form["groupPermissions"]; !ok || len(vals) != 1 || vals[0] != "" {
		t.Errorf("groupPermissions = %q (present=%t), want a single empty string", vals, ok)
	}
	for _, r := range *got {
		if _, ok := r.form["userPermissions"]; ok {
			t.Error("userPermissions must never be sent")
		}
		if r.form.Get("section") != "Zones" {
			t.Errorf("section = %q, want Zones", r.form.Get("section"))
		}
	}
	const want = "DHCP Administrators|false|true|false|Everyone|true|false|false"
	if g := (*got)[1].form.Get("groupPermissions"); g != want {
		t.Errorf("groupPermissions = %q, want %q", g, want)
	}
}

func TestPermissionsSetGroups_RejectsPipeInGroupName(t *testing.T) {
	srv, got := captureServer(t)
	c, err := NewClient(ClientConfig{BaseURL: srv.URL, Token: "t"})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := c.PermissionsSetGroups(context.Background(), "Logs", []GroupPermission{{Name: "a|b"}}); err == nil {
		t.Fatal("want an error for a group name containing '|'")
	}
	if len(*got) != 0 {
		t.Fatal("no request may be sent for an invalid group name")
	}
}
