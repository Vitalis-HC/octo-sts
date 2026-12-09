// Copyright 2024 Chainguard, Inc.
// SPDX-License-Identifier: Apache-2.0

package maxsize

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/coreos/go-oidc/v3/oidc"
)

func TestCompile(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		issuer := "http://" + r.Host
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":   issuer,
			"jwks_uri": issuer + "/keys",
		})
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	tests := []struct {
		name    string
		size    int64
		wantErr bool
	}{{
		name:    "large size",
		size:    1000000, // 1M bytes
		wantErr: false,
	}, {
		name:    "medium size",
		size:    10000, // 10000 bytes
		wantErr: false,
	}, {
		name:    "tiny size",
		size:    10, // 10 bytes
		wantErr: true,
	}}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := oidc.ClientContext(context.Background(), &http.Client{
				Transport: NewRoundTripper(tt.size, http.DefaultTransport),
			})
			if _, err := oidc.NewProvider(ctx, server.URL); (err != nil) != tt.wantErr {
				t.Errorf("constructing provider with size limit %d: %v", tt.size, err)
			}
		})
	}
}
