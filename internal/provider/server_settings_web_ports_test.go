// Copyright (c) 2026 Alex Ackerman
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"
)

func TestBuildParams_WebServicePorts(t *testing.T) {
	r := &ServerSettingsResource{}
	m := settingsModel(types.ListNull(types.StringType), types.StringNull())
	m.WebServiceHttpPort = types.Int64Null()
	m.WebServiceTlsPort = types.Int64Null()

	params := r.buildParams(context.Background(), &m)
	if _, ok := params["webServiceHttpPort"]; ok {
		t.Error("unmanaged web_service_http_port was sent")
	}
	if _, ok := params["webServiceTlsPort"]; ok {
		t.Error("unmanaged web_service_tls_port was sent")
	}

	m.WebServiceHttpPort = types.Int64Value(5380)
	m.WebServiceTlsPort = types.Int64Value(53443)
	params = r.buildParams(context.Background(), &m)
	if params["webServiceHttpPort"] != "5380" || params["webServiceTlsPort"] != "53443" {
		t.Errorf("ports not sent: %v", params)
	}
}

func TestReadState_WebServicePortsLiveDrift(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/settings/get", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `{"status":"ok","response":{"webServiceHttpPort":8080,"webServiceTlsPort":8443}}`)
	})
	r := &ServerSettingsResource{client: newTestClient(t, mux)}

	managed := settingsModel(types.ListNull(types.StringType), types.StringNull())
	managed.WebServiceHttpPort = types.Int64Value(5380)
	managed.WebServiceTlsPort = types.Int64Value(53443)
	if err := r.readState(context.Background(), &managed); err != nil {
		t.Fatal(err)
	}
	if managed.WebServiceHttpPort.ValueInt64() != 8080 || managed.WebServiceTlsPort.ValueInt64() != 8443 {
		t.Errorf("live drift not read back: http=%v tls=%v", managed.WebServiceHttpPort, managed.WebServiceTlsPort)
	}

	unmanaged := settingsModel(types.ListNull(types.StringType), types.StringNull())
	unmanaged.WebServiceHttpPort = types.Int64Null()
	unmanaged.WebServiceTlsPort = types.Int64Null()
	if err := r.readState(context.Background(), &unmanaged); err != nil {
		t.Fatal(err)
	}
	if !unmanaged.WebServiceHttpPort.IsNull() || !unmanaged.WebServiceTlsPort.IsNull() {
		t.Error("unmanaged ports were populated by read")
	}
}
