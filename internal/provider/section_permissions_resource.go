// Copyright (c) 2026 Alex Ackerman
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/darkhonor/terraform-provider-technitium/internal/client"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ resource.Resource                   = &SectionPermissionsResource{}
	_ resource.ResourceWithImportState    = &SectionPermissionsResource{}
	_ resource.ResourceWithValidateConfig = &SectionPermissionsResource{}
	_ resource.ResourceWithModifyPlan     = &SectionPermissionsResource{}
)

// permissionSections are the server's PermissionSection names except Unknown.
// The server parses the value case-insensitively and also accepts numbers and
// comma lists, which would bypass the forced-group handling, so the exact
// names are enforced here.
var permissionSections = []string{
	"Dashboard", "Zones", "Cache", "Allowed", "Blocked", "Apps",
	"DnsClient", "Settings", "DhcpServer", "Administration", "Logs",
}

func NewSectionPermissionsResource() resource.Resource {
	return &SectionPermissionsResource{}
}

// SectionPermissionsResource manages the group permissions of one Technitium
// permission section. User permissions are not managed.
type SectionPermissionsResource struct {
	client *client.Client
}

type SectionPermissionsResourceModel struct {
	ID               types.String `tfsdk:"id"`
	Section          types.String `tfsdk:"section"`
	GroupPermissions types.Map    `tfsdk:"group_permissions"`
}

type groupPermissionModel struct {
	CanView   types.Bool `tfsdk:"can_view"`
	CanModify types.Bool `tfsdk:"can_modify"`
	CanDelete types.Bool `tfsdk:"can_delete"`
}

var groupPermissionAttrTypes = map[string]attr.Type{
	"can_view":   types.BoolType,
	"can_modify": types.BoolType,
	"can_delete": types.BoolType,
}

func (r *SectionPermissionsResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_section_permissions"
}

func (r *SectionPermissionsResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manages the group permissions of one Technitium permission section, e.g. Logs or " +
			"Zones, including the Everyone group. The configured map is authoritative: groups not listed " +
			"lose their access. User permissions are not managed and are left untouched. " +
			"Administrators always keep view/modify/delete on every section, DNS Administrators on Zones " +
			"and DHCP Administrators on DhcpServer; the server forces these, so they are neither managed " +
			"nor allowed in configuration. The server applies permissions on the cluster Primary and " +
			"replicates them to Secondaries, so use a provider pointed at the Primary. Destroying the " +
			"resource only removes it from state and leaves the permissions as they are.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description: "The section name.",
				Computed:    true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"section": schema.StringAttribute{
				Description: "The permission section name as the server spells it, e.g. Dashboard, Zones, " +
					"Cache, Allowed, Blocked, Apps, DnsClient, Settings, DhcpServer, Administration or Logs. " +
					"Must be one of these names, case-sensitive.",
				Required: true,
				Validators: []validator.String{
					stringvalidator.OneOf(permissionSections...),
				},
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"group_permissions": schema.MapNestedAttribute{
				Description: "Permissions keyed by group name. The group must already exist: the server " +
					"drops unknown group names silently, which this resource reports as an error. " +
					"An empty map removes all non-forced groups from the section.",
				Required: true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"can_view": schema.BoolAttribute{
							Description: "Whether the group can view the section.",
							Required:    true,
						},
						"can_modify": schema.BoolAttribute{
							Description: "Whether the group can modify the section.",
							Required:    true,
						},
						"can_delete": schema.BoolAttribute{
							Description: "Whether the group can delete in the section.",
							Required:    true,
						},
					},
				},
			},
		},
	}
}

func (r *SectionPermissionsResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	providerData, ok := req.ProviderData.(*TechnitiumProviderData)
	if !ok {
		resp.Diagnostics.AddError("Unexpected Resource Configure Type",
			fmt.Sprintf("Expected *TechnitiumProviderData, got: %T", req.ProviderData))
		return
	}
	r.client = providerData.Client
}

// ValidateConfig rejects the groups the server forces. Administrators is
// rejected whatever the section; the section-specific groups only once the
// section is known.
func (r *SectionPermissionsResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var section types.String
	var perms types.Map
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("section"), &section)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("group_permissions"), &perms)...)
	if resp.Diagnostics.HasError() || perms.IsNull() || perms.IsUnknown() {
		return
	}

	rejectForcedGroups(section, perms, &resp.Diagnostics)
}

// ModifyPlan repeats the forced-group check once the section is known. At
// validate time the section can still be unknown, which leaves the
// section-specific forced groups unchecked.
func (r *SectionPermissionsResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	var section types.String
	var perms types.Map
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("section"), &section)...)
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("group_permissions"), &perms)...)
	if resp.Diagnostics.HasError() || perms.IsNull() || perms.IsUnknown() {
		return
	}
	rejectForcedGroups(section, perms, &resp.Diagnostics)
}

func rejectForcedGroups(section types.String, perms types.Map, diags *diag.Diagnostics) {
	sectionName := ""
	if !section.IsNull() && !section.IsUnknown() {
		sectionName = section.ValueString()
	}
	for name := range perms.Elements() {
		if client.IsForcedPermissionGroup(sectionName, name) {
			diags.AddAttributeError(path.Root("group_permissions").AtMapKey(name),
				"Group is forced by the server",
				fmt.Sprintf("%q always has view/modify/delete on this section and cannot be configured; remove it from group_permissions.", name))
		}
	}
}

// wanted converts the planned map into client permissions without forced groups.
func (r *SectionPermissionsResource) wanted(ctx context.Context, section string, m types.Map) ([]client.GroupPermission, error) {
	var elems map[string]groupPermissionModel
	if diags := m.ElementsAs(ctx, &elems, false); diags.HasError() {
		return nil, fmt.Errorf("reading group_permissions: %v", diags)
	}
	out := make([]client.GroupPermission, 0, len(elems))
	for name, e := range elems {
		out = append(out, client.GroupPermission{
			Name:      name,
			CanView:   e.CanView.ValueBool(),
			CanModify: e.CanModify.ValueBool(),
			CanDelete: e.CanDelete.ValueBool(),
		})
	}
	return client.WithoutForcedPermissionGroups(section, out), nil
}

func permissionsToMap(perms []client.GroupPermission) (types.Map, error) {
	elems := make(map[string]attr.Value, len(perms))
	for _, p := range perms {
		obj, diags := types.ObjectValue(groupPermissionAttrTypes, map[string]attr.Value{
			"can_view":   types.BoolValue(p.CanView),
			"can_modify": types.BoolValue(p.CanModify),
			"can_delete": types.BoolValue(p.CanDelete),
		})
		if diags.HasError() {
			return types.MapNull(types.ObjectType{AttrTypes: groupPermissionAttrTypes}), fmt.Errorf("%v", diags)
		}
		elems[p.Name] = obj
	}
	m, diags := types.MapValue(types.ObjectType{AttrTypes: groupPermissionAttrTypes}, elems)
	if diags.HasError() {
		return m, fmt.Errorf("%v", diags)
	}
	return m, nil
}

// diffPermissions reports the differences between what was sent and what the
// server returned, both without forced groups. Empty means they match.
func diffPermissions(want, got []client.GroupPermission) []string {
	index := func(perms []client.GroupPermission) map[string]client.GroupPermission {
		m := make(map[string]client.GroupPermission, len(perms))
		for _, p := range perms {
			m[p.Name] = p
		}
		return m
	}
	w, g := index(want), index(got)
	var diffs []string
	for name, p := range w {
		if q, ok := g[name]; !ok {
			diffs = append(diffs, fmt.Sprintf("%q was dropped by the server (unknown group?)", name))
		} else if p != q {
			diffs = append(diffs, fmt.Sprintf("%q differs: sent %+v, server holds %+v", name, p, q))
		}
	}
	for name := range g {
		if _, ok := w[name]; !ok {
			diffs = append(diffs, fmt.Sprintf("%q is on the server but was not sent", name))
		}
	}
	sort.Strings(diffs)
	return diffs
}

// checkGroupsExist fails when a group does not exist, or exists under a
// different case. The server matches names case-insensitively but reports its
// own spelling, so a differently cased key could never match the response.
func (r *SectionPermissionsResource) checkGroupsExist(ctx context.Context, want []client.GroupPermission) error {
	if len(want) == 0 {
		return nil
	}
	groups, err := r.client.GroupList(ctx)
	if err != nil {
		return err
	}
	// groups/list leaves out the built-in Everyone group (it is always there).
	groups = append(groups, "Everyone")
	for _, w := range want {
		found := ""
		for _, g := range groups {
			if strings.EqualFold(g, w.Name) {
				found = g
				break
			}
		}
		switch {
		case found == "":
			return fmt.Errorf("group %q does not exist on the server; nothing was changed", w.Name)
		case found != w.Name:
			return fmt.Errorf("group %q exists as %q; write the key exactly as the server has it; nothing was changed", w.Name, found)
		}
	}
	return nil
}

// apply sends the planned permissions and verifies the server's answer.
func (r *SectionPermissionsResource) apply(ctx context.Context, plan *SectionPermissionsResourceModel) error {
	section := plan.Section.ValueString()
	want, err := r.wanted(ctx, section, plan.GroupPermissions)
	if err != nil {
		return err
	}
	// The server replaces the whole table before it drops unknown names, so
	// every name is checked against the group list first.
	if err := r.checkGroupsExist(ctx, want); err != nil {
		return err
	}
	got, err := r.client.PermissionsSetGroups(ctx, section, want)
	if err != nil {
		return err
	}
	if diffs := diffPermissions(want, client.WithoutForcedPermissionGroups(section, got)); len(diffs) > 0 {
		return fmt.Errorf("the server did not store the permissions as sent: %s", strings.Join(diffs, "; "))
	}
	plan.ID = types.StringValue(section)
	return nil
}

func (r *SectionPermissionsResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan SectionPermissionsResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.apply(ctx, &plan); err != nil {
		resp.Diagnostics.AddError("Error setting section permissions", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *SectionPermissionsResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state SectionPermissionsResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	section := state.Section.ValueString()
	got, err := r.client.PermissionsGet(ctx, section)
	if err != nil {
		resp.Diagnostics.AddError("Error reading section permissions", err.Error())
		return
	}
	m, err := permissionsToMap(client.WithoutForcedPermissionGroups(section, got))
	if err != nil {
		resp.Diagnostics.AddError("Error reading section permissions", err.Error())
		return
	}
	state.ID = types.StringValue(section)
	state.GroupPermissions = m
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *SectionPermissionsResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan SectionPermissionsResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.apply(ctx, &plan); err != nil {
		resp.Diagnostics.AddError("Error setting section permissions", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// Delete only drops the resource from state: the section always needs some
// permission table, and there is no neutral state to return it to.
func (r *SectionPermissionsResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state SectionPermissionsResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.AddWarning("Section permissions left in place",
		fmt.Sprintf("Section %q is no longer managed by Terraform; its permissions on the server were not changed.", state.Section.ValueString()))
}

func (r *SectionPermissionsResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("section"), req.ID)...)
}
