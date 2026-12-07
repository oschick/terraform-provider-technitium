// Copyright (c) 2026 Alex Ackerman
// SPDX-License-Identifier: MPL-2.0

package client

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAppConfigSet_ErrorDoesNotEchoConfig(t *testing.T) {
	const secretCfg = `{"dbPassword":"hunter2-not-for-logs"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		// an error that quotes the submitted config, JSON-body and plain-body alike
		_, _ = fmt.Fprintf(w, `{"status":"error","errorMessage":"bad config: %s"}`, strings.ReplaceAll(r.PostForm.Get("config"), `"`, `\"`))
	}))
	defer srv.Close()
	c, err := NewClient(ClientConfig{BaseURL: srv.URL, Token: "tok-9z"})
	if err != nil {
		t.Fatal(err)
	}
	err = c.AppConfigSet(context.Background(), "Demo App", secretCfg)
	if err == nil {
		t.Fatal("want an error")
	}
	if strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("error echoes the config: %v", err)
	}
}
