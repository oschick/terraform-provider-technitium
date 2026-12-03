// Copyright (c) 2026 Alex Ackerman
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/darkhonor/terraform-provider-technitium/internal/client"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

// TestAccSectionPermissionsResource_logsEveryone drives Everyone's access to
// the Logs section and checks the effect with a non-admin user's API token:
// refused once Everyone is removed, allowed once Everyone gets view. Destroy
// must leave the permissions on the server as they are.
func TestAccSectionPermissionsResource_logsEveryone(t *testing.T) {
	const res = "technitium_section_permissions.logs"

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             checkLogsEveryoneStillViews,
		Steps: []resource.TestStep{
			{
				Config: testAccSectionPermissionsLogsConfig(`{}`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(res, "id", "Logs"),
					resource.TestCheckResourceAttr(res, "group_permissions.%", "0"),
					checkNonAdminLogsRead(false),
				),
			},
			{
				Config: testAccSectionPermissionsLogsConfig(`{
    Everyone = { can_view = false, can_modify = false, can_delete = false }
  }`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(res, "group_permissions.Everyone.can_view", "false"),
					checkNonAdminLogsRead(false),
				),
			},
			{
				Config: testAccSectionPermissionsLogsConfig(`{
    Everyone = { can_view = true, can_modify = false, can_delete = false }
  }`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(res, "group_permissions.%", "1"),
					resource.TestCheckResourceAttr(res, "group_permissions.Everyone.can_view", "true"),
					resource.TestCheckResourceAttr(res, "group_permissions.Everyone.can_modify", "false"),
					checkNonAdminLogsRead(true),
				),
			},
			{
				ResourceName:      res,
				ImportState:       true,
				ImportStateId:     "Logs",
				ImportStateVerify: true,
			},
		},
	})
}

// An unknown group name is does not exist on the server without an error; the
// resource must turn that into a failure.
func TestAccSectionPermissionsResource_unknownGroupFails(t *testing.T) {
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccProviderHCL() + `
resource "technitium_section_permissions" "logs" {
  section = "Logs"
  group_permissions = {
    "acc-no-such-group" = { can_view = true, can_modify = false, can_delete = false }
  }
}
`,
				ExpectError: regexp.MustCompile(`does not exist on the server`),
			},
		},
	})
}

func TestAccSectionPermissionsResource_forcedGroupRejected(t *testing.T) {
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccProviderHCL() + `
resource "technitium_section_permissions" "logs" {
  section = "Logs"
  group_permissions = {
    Administrators = { can_view = true, can_modify = true, can_delete = true }
  }
}
`,
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`forced by the server`),
			},
		},
	})
}

func testAccSectionPermissionsLogsConfig(groups string) string {
	return testAccProviderHCL() + fmt.Sprintf(`
resource "technitium_user" "nonadmin" {
  username = "acc-perm-user"
  password = "Acc-Perm-Pass-1!"
}

resource "technitium_api_token" "nonadmin" {
  user       = technitium_user.nonadmin.username
  token_name = "acc-perm-token"
}

resource "technitium_section_permissions" "logs" {
  section           = "Logs"
  group_permissions = %s
}
`, groups)
}

// checkNonAdminLogsRead reads the log list with the non-admin user's token and
// asserts the outcome. A refusal must be a permission refusal, not an
// authentication failure, or the test would pass for the wrong reason.
func checkNonAdminLogsRead(wantAllowed bool) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources["technitium_api_token.nonadmin"]
		if !ok {
			return fmt.Errorf("technitium_api_token.nonadmin not in state")
		}
		status, message, err := logsList(rs.Primary.Attributes["token"])
		if err != nil {
			return err
		}
		if wantAllowed {
			if status != "ok" {
				return fmt.Errorf("Logs read refused (status=%s, %s), want allowed", status, message)
			}
			return nil
		}
		if status != "error" || !strings.Contains(strings.ToLower(message), "denied") {
			return fmt.Errorf("Logs read: status=%s message=%q, want an access-denied error", status, message)
		}
		return nil
	}
}

func logsList(token string) (status, message string, err error) {
	cfg := acceptanceClientConfig()
	httpClient := &http.Client{Timeout: 30 * time.Second}
	if cfg.CACertFile != "" {
		pem, readErr := os.ReadFile(cfg.CACertFile)
		if readErr != nil {
			return "", "", readErr
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(pem)
		httpClient.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	}

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, cfg.BaseURL+"/api/logs/list", nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", "", err
	}
	defer func() { _ = resp.Body.Close() }()

	var body struct {
		Status       string `json:"status"`
		ErrorMessage string `json:"errorMessage"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return "", "", fmt.Errorf("decoding logs list response: %w", err)
	}
	return body.Status, body.ErrorMessage, nil
}

// checkLogsEveryoneStillViews asserts that destroying the resource left the
// server's Logs permissions as the last step set them.
func checkLogsEveryoneStillViews(_ *terraform.State) error {
	c, err := client.NewClient(acceptanceClientConfig())
	if err != nil {
		return err
	}
	perms, err := c.PermissionsGet(context.Background(), "Logs")
	if err != nil {
		return err
	}
	for _, p := range perms {
		if p.Name == "Everyone" && p.CanView {
			return nil
		}
	}
	return fmt.Errorf("Everyone lost view on Logs after destroy; permissions: %+v", perms)
}

// A typo must fail before any write: the server replaces the whole table
// first and only then drops the names it does not know.
func TestSectionPermissions_UnknownOrMiscasedGroupMakesNoSetCall(t *testing.T) {
	for name, key := range map[string]string{"unknown": "no-such-group", "miscased": "everyone"} {
		t.Run(name, func(t *testing.T) {
			var setCalls int
			r := &SectionPermissionsResource{client: newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				switch req.URL.Path {
				case "/api/admin/groups/list":
					_, _ = fmt.Fprint(w, `{"status":"ok","response":{"groups":[{"name":"Administrators"},{"name":"Everyone"}]}}`)
				case "/api/admin/permissions/set":
					setCalls++
					_, _ = fmt.Fprint(w, `{"status":"ok","response":{"groupPermissions":[]}}`)
				}
			}))}
			perms, err := permissionsToMap([]client.GroupPermission{{Name: key, CanView: true}})
			if err != nil {
				t.Fatal(err)
			}
			plan := &SectionPermissionsResourceModel{Section: types.StringValue("Zones"), GroupPermissions: perms}
			if err := r.apply(context.Background(), plan); err == nil {
				t.Fatal("want an error for a group the server does not have under that exact name")
			}
			if setCalls != 0 {
				t.Fatalf("Set was called %d times, want 0", setCalls)
			}
		})
	}
}
