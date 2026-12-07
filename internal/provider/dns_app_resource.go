// Copyright (c) 2026 Alex Ackerman
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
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
}

type DNSAppResourceModel struct {
	ID      types.String `tfsdk:"id"`
	Name    types.String `tfsdk:"name"`
	Version types.String `tfsdk:"version"`
	URL     types.String `tfsdk:"url"`
	SHA256  types.String `tfsdk:"sha256"`
	Config  types.String `tfsdk:"config"`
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
			"sha256, so after an import they come from the configuration; the first apply after an import " +
			"only records them and uploads nothing when the installed version already equals version. " +
			"Later, a changed version or a changed sha256 uploads the archive again; a changed url alone " +
			"does not. An app that is already installed is never taken over by create: import it " +
			"(terraform import, or an import block with the app name as ID). legacy_token_auth is not " +
			"supported for this resource. When config is set, the resource owns the app's whole config " +
			"text and writes it after every install or update; when config is unset, the config is not read " +
			"or written.",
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
			"config": schema.StringAttribute{
				Description: "The app's FULL config text, usually JSON (use jsonencode). Replaces the whole " +
					"config on the server; nothing is merged, so a partial config drops every other setting " +
					"back to the app's built-in defaults. It is applied after every install or archive upload " +
					"(a re-installed app may reset it) and whenever it changes. A config the app rejects fails the " +
					"apply and leaves the previous config in place. Technitium may reformat JSON; values that parse " +
					"as equal JSON cause no difference. When unset, the config is unmanaged: it is neither " +
					"read nor written. An import leaves it unset until the configuration sets it. " +
					"The attribute is not marked sensitive, so plans show it; an app config that holds " +
					"credentials must come from a sensitive variable, which Terraform then hides.",
				Optional: true,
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
	if err := c.CheckAppUpload(); err != nil {
		return err
	}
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
		return fmt.Errorf("the archive installed version %q, but version is configured as %q: "+
			"version must equal the server-reported string exactly (for example \"9.0\", not \"9\")",
			app.Version, m.Version.ValueString())
	}
	return nil
}

// configsEqual compares app config texts: as JSON when both parse, else exactly.
func configsEqual(a, b string) bool {
	var av, bv any
	if json.Unmarshal([]byte(a), &av) == nil && json.Unmarshal([]byte(b), &bv) == nil {
		return reflect.DeepEqual(av, bv)
	}
	return a == b
}

// applyDNSAppConfig writes the planned config when it is managed.
func applyDNSAppConfig(ctx context.Context, c *client.Client, m DNSAppResourceModel) error {
	if m.Config.IsNull() || m.Config.IsUnknown() {
		return nil
	}
	return c.AppConfigSet(ctx, m.Name.ValueString(), m.Config.ValueString())
}

// configChanged reports whether the planned config differs from the prior state's.
func configChanged(plan, prior DNSAppResourceModel) bool {
	if plan.Config.IsNull() || prior.Config.IsNull() {
		return plan.Config.IsNull() != prior.Config.IsNull()
	}
	return !configsEqual(plan.Config.ValueString(), prior.Config.ValueString())
}

// createDNSApp installs the app. An app that is already installed is never
// taken over: adoption is by import only. installed reports whether the app
// is on the server afterwards, even when applying the config then failed, so
// the caller can record it instead of leaving an unmanaged install behind.
func createDNSApp(ctx context.Context, c *client.Client, hc *http.Client, plan DNSAppResourceModel) (installed bool, err error) {
	name := plan.Name.ValueString()
	if err := c.CheckAppUpload(); err != nil {
		return false, err
	}
	_, err = c.AppGet(ctx, name)
	if err == nil {
		return false, fmt.Errorf("DNS App %q is already installed; import it instead (terraform import / an import block with the app name as ID)", name)
	}
	if !errors.Is(err, client.ErrAppNotFound) {
		return false, fmt.Errorf("reading DNS App before install: %w", err)
	}
	if err := applyDNSApp(ctx, c, hc, plan, false); err != nil {
		return false, err
	}
	return true, applyDNSAppConfig(ctx, c, plan)
}

// refreshDNSAppConfig returns the config to keep in state: null stays null
// (unmanaged); a managed config keeps its spelling when the server's is JSON-equal
// and is replaced by the server's text on drift.
func refreshDNSAppConfig(ctx context.Context, c *client.Client, name string, cur types.String) (types.String, error) {
	if cur.IsNull() {
		return cur, nil
	}
	live, err := c.AppConfigGet(ctx, name)
	if err != nil {
		return cur, err
	}
	if configsEqual(live, cur.ValueString()) {
		return cur, nil
	}
	return types.StringValue(live), nil
}

// updateDNSApp uploads the archive when the installed version differs from the
// planned one, or when the prior state's sha256 is set and differs from the
// planned one. A null prior sha256 (right after an import) and a changed url
// alone upload nothing: the first apply after an import only records url and sha256.
func updateDNSApp(ctx context.Context, c *client.Client, hc *http.Client, plan, prior DNSAppResourceModel) error {
	app, err := c.AppGet(ctx, plan.Name.ValueString())
	if err != nil && !errors.Is(err, client.ErrAppNotFound) {
		return fmt.Errorf("reading DNS App before update: %w", err)
	}
	installed := err == nil
	changedPin := !prior.SHA256.IsNull() && !strings.EqualFold(prior.SHA256.ValueString(), plan.SHA256.ValueString())
	if installed && app.Version == plan.Version.ValueString() && !changedPin {
		if configChanged(plan, prior) {
			return applyDNSAppConfig(ctx, c, plan)
		}
		return nil
	}
	if err := applyDNSApp(ctx, c, hc, plan, installed); err != nil {
		return err
	}
	return applyDNSAppConfig(ctx, c, plan)
}

// deleteDNSApp uninstalls the app; one that is already gone counts as done.
func deleteDNSApp(ctx context.Context, c *client.Client, name string) error {
	if err := c.AppUninstall(ctx, name); err != nil {
		if _, getErr := c.AppGet(ctx, name); errors.Is(getErr, client.ErrAppNotFound) {
			return nil
		}
		return err
	}
	return nil
}

func (r *DNSAppResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan DNSAppResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	installed, err := createDNSApp(ctx, r.client, nil, plan)
	if err != nil {
		if installed {
			// The app is on the server but its config was not applied: record
			// it (config unset, so the next plan sees the difference) so a
			// retry does not hit "already installed".
			plan.ID = plan.Name
			plan.Config = types.StringNull()
			resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
		}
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
	cfg, err := refreshDNSAppConfig(ctx, r.client, app.Name, state.Config)
	if err != nil {
		resp.Diagnostics.AddError("Error reading DNS App config", err.Error())
		return
	}
	state.Config = cfg
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *DNSAppResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, prior DNSAppResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := updateDNSApp(ctx, r.client, nil, plan, prior); err != nil {
		resp.Diagnostics.AddError("Error updating DNS App", err.Error())
		return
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
	if err := deleteDNSApp(ctx, r.client, state.Name.ValueString()); err != nil {
		resp.Diagnostics.AddError("Error uninstalling DNS App", err.Error())
	}
}

func (r *DNSAppResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	name := strings.TrimSpace(req.ID)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), name)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), name)...)
}
