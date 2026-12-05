// Copyright (c) 2026 Alex Ackerman
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/darkhonor/terraform-provider-technitium/internal/client"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ resource.Resource                = &DNSAppResource{}
	_ resource.ResourceWithImportState = &DNSAppResource{}
)

var sha256Hex = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

func NewDNSAppResource() resource.Resource {
	return &DNSAppResource{}
}

// DNSAppResource installs one DNS App from a checksum-pinned archive.
type DNSAppResource struct {
	client *client.Client
	// download is the HTTP client for the archive; nil means the default one.
	download *http.Client
}

type DNSAppResourceModel struct {
	ID      types.String `tfsdk:"id"`
	Name    types.String `tfsdk:"name"`
	Version types.String `tfsdk:"version"`
	URL     types.String `tfsdk:"url"`
	SHA256  types.String `tfsdk:"sha256"`
}

func (r *DNSAppResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_dns_app"
}

func (r *DNSAppResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Installs a Technitium DNS App from a checksum-pinned zip archive. The provider downloads " +
			"the archive over https, verifies its sha256, and only then uploads it to the server through " +
			"the install or update API; the server never fetches the archive itself, so the checksum always " +
			"applies. Changing version updates the installed app in place; changing name replaces it. " +
			"Destroying the resource uninstalls the app. The server does not report the archive's url or " +
			"sha256, so after an import they come from the configuration; when the installed version " +
			"already equals version, applying them changes nothing on the server.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description: "The app name.",
				Computed:    true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"name": schema.StringAttribute{
				Description: "The app name as the server lists it, e.g. \"Query Logs (Sqlite)\".",
				Required:    true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"version": schema.StringAttribute{
				Description: "The version the archive installs. Read from the server; a difference triggers an update.",
				Required:    true,
			},
			"url": schema.StringAttribute{
				Description: "The https URL of the app's zip archive.",
				Required:    true,
				Validators: []validator.String{
					stringvalidator.RegexMatches(regexp.MustCompile(`^(?i)https://[^/\s]+`), "must be an https URL"),
				},
			},
			"sha256": schema.StringAttribute{
				Description: "The SHA-256 of the archive, 64 hex characters. Verified before any upload.",
				Required:    true,
				Validators: []validator.String{
					stringvalidator.RegexMatches(sha256Hex, "must be 64 hex characters"),
				},
			},
		},
	}
}

func (r *DNSAppResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

// applyDNSApp downloads the archive, verifies its sha256, and only then
// uploads it (update when the app is installed, install otherwise). It
// returns an error if the installed version afterwards differs from version.
func applyDNSApp(ctx context.Context, c *client.Client, hc *http.Client, m DNSAppResourceModel, update bool) error {
	archive, err := client.DownloadAppArchive(ctx, hc, m.URL.ValueString(), m.SHA256.ValueString())
	if err != nil {
		return err
	}
	name := m.Name.ValueString()
	if update {
		err = c.AppUpdate(ctx, name, archive)
	} else {
		err = c.AppInstall(ctx, name, archive)
	}
	if err != nil {
		return err
	}
	app, err := c.AppGet(ctx, name)
	if err != nil {
		return fmt.Errorf("reading DNS App after upload: %w", err)
	}
	if app.Version != m.Version.ValueString() {
		return fmt.Errorf("the archive installed version %q, not the configured %q", app.Version, m.Version.ValueString())
	}
	return nil
}

func (r *DNSAppResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan DNSAppResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// An app that is already installed is updated, so applying an app the
	// server got from elsewhere does not fail; the sha256 still gates the upload.
	_, err := r.client.AppGet(ctx, plan.Name.ValueString())
	if err != nil && !errors.Is(err, client.ErrAppNotFound) {
		resp.Diagnostics.AddError("Error reading DNS App before install", err.Error())
		return
	}
	if err := applyDNSApp(ctx, r.client, r.download, plan, err == nil); err != nil {
		resp.Diagnostics.AddError("Error installing DNS App", err.Error())
		return
	}
	plan.ID = plan.Name
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *DNSAppResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state DNSAppResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	app, err := r.client.AppGet(ctx, state.Name.ValueString())
	if err != nil {
		if errors.Is(err, client.ErrAppNotFound) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Error reading DNS App", err.Error())
		return
	}
	state.ID = types.StringValue(app.Name)
	state.Version = types.StringValue(app.Version)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *DNSAppResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan DNSAppResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	app, err := r.client.AppGet(ctx, plan.Name.ValueString())
	if err != nil && !errors.Is(err, client.ErrAppNotFound) {
		resp.Diagnostics.AddError("Error reading DNS App before update", err.Error())
		return
	}
	// The installed version already matches (adoption after an import, or a
	// changed url or sha256 alone): record the values, change nothing on the server.
	if err != nil || app.Version != plan.Version.ValueString() {
		if err := applyDNSApp(ctx, r.client, r.download, plan, err == nil); err != nil {
			resp.Diagnostics.AddError("Error updating DNS App", err.Error())
			return
		}
	}
	plan.ID = plan.Name
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *DNSAppResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state DNSAppResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.AppUninstall(ctx, state.Name.ValueString()); err != nil {
		if _, getErr := r.client.AppGet(ctx, state.Name.ValueString()); errors.Is(getErr, client.ErrAppNotFound) {
			return
		}
		resp.Diagnostics.AddError("Error uninstalling DNS App", err.Error())
	}
}

func (r *DNSAppResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	name := strings.TrimSpace(req.ID)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), name)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), name)...)
}
