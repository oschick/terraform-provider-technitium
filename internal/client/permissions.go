// Copyright (c) 2026 Alex Ackerman
// SPDX-License-Identifier: MPL-2.0

package client

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// GroupPermission is one group's access to a permission section.
type GroupPermission struct {
	Name      string `json:"name"`
	CanView   bool   `json:"canView"`
	CanModify bool   `json:"canModify"`
	CanDelete bool   `json:"canDelete"`
}

// ForcedPermissionGroups returns the groups the server forces to
// view/modify/delete on every section write that carries groupPermissions:
// Administrators everywhere, DNS Administrators on Zones and DHCP
// Administrators on DhcpServer. They cannot be changed or removed.
func ForcedPermissionGroups(section string) []string {
	groups := []string{"Administrators"}
	switch {
	case strings.EqualFold(section, "Zones"):
		groups = append(groups, "DNS Administrators")
	case strings.EqualFold(section, "DhcpServer"):
		groups = append(groups, "DHCP Administrators")
	}
	return groups
}

// IsForcedPermissionGroup reports whether the server forces the group's
// access on the section.
func IsForcedPermissionGroup(section, group string) bool {
	for _, forced := range ForcedPermissionGroups(section) {
		if strings.EqualFold(forced, group) {
			return true
		}
	}
	return false
}

// WithoutForcedPermissionGroups returns the permissions minus the forced
// groups of the section.
func WithoutForcedPermissionGroups(section string, perms []GroupPermission) []GroupPermission {
	out := make([]GroupPermission, 0, len(perms))
	for _, p := range perms {
		if !IsForcedPermissionGroup(section, p.Name) {
			out = append(out, p)
		}
	}
	return out
}

// encodeGroupPermissions encodes the permissions as the API's
// name|view|modify|delete|... string, sorted by name. An empty list encodes
// as the empty string, which the server reads as "clear the table".
func encodeGroupPermissions(perms []GroupPermission) (string, error) {
	sorted := append([]GroupPermission(nil), perms...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })

	parts := make([]string, 0, len(sorted)*4)
	for _, p := range sorted {
		if p.Name == "" || strings.Contains(p.Name, "|") {
			return "", fmt.Errorf("group name %q cannot be empty or contain '|'", p.Name)
		}
		parts = append(parts, p.Name,
			fmt.Sprintf("%t", p.CanView), fmt.Sprintf("%t", p.CanModify), fmt.Sprintf("%t", p.CanDelete))
	}
	return strings.Join(parts, "|"), nil
}

func parseGroupPermissions(raw json.RawMessage) ([]GroupPermission, error) {
	var result struct {
		GroupPermissions []GroupPermission `json:"groupPermissions"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, fmt.Errorf("parsing permissions response: %w", err)
	}
	return result.GroupPermissions, nil
}

// PermissionsGet returns the group permissions of a section, including the
// groups the server forces.
func (c *Client) PermissionsGet(ctx context.Context, section string) ([]GroupPermission, error) {
	resp, err := c.doGet(ctx, "/api/admin/permissions/get", url.Values{"section": {section}})
	if err != nil {
		return nil, fmt.Errorf("getting permissions of section %q: %w", section, err)
	}
	return parseGroupPermissions(resp.Response)
}

// PermissionsSetGroups replaces the group permissions of a section and returns
// the table the server holds afterwards, including the forced groups. It
// always sends groupPermissions (empty string when nothing is left) and never
// sends userPermissions, so user permissions are untouched. Forced groups are
// dropped from the request. Group names the server does not know are dropped
// by the server without an error; compare the result to detect that.
func (c *Client) PermissionsSetGroups(ctx context.Context, section string, perms []GroupPermission) ([]GroupPermission, error) {
	encoded, err := encodeGroupPermissions(WithoutForcedPermissionGroups(section, perms))
	if err != nil {
		return nil, fmt.Errorf("setting permissions of section %q: %w", section, err)
	}
	resp, err := c.doPost(ctx, "/api/admin/permissions/set", url.Values{
		"section":          {section},
		"groupPermissions": {encoded},
	})
	if err != nil {
		return nil, fmt.Errorf("setting permissions of section %q: %w", section, err)
	}
	return parseGroupPermissions(resp.Response)
}
