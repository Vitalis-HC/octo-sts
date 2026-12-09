// Copyright 2026 Chainguard, Inc.
// SPDX-License-Identifier: Apache-2.0

package octosts

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	pboidc "chainguard.dev/sdk/proto/platform/oidc/v1"
	"github.com/google/go-github/v88/github"
	"github.com/octo-sts/app/pkg/ghinstall"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestPolicyReaderApp(t *testing.T) {
	previous := http.DefaultClient
	http.DefaultClient = &http.Client{Transport: auditRevokeTransport{}}
	t.Cleanup(func() { http.DefaultClient = previous })

	const readerID, otherID = int64(5657072), int64(5671009)
	for _, tc := range []struct {
		name, scope, repo, pin, token string
		code                          codes.Code
	}{
		{"org reader pin", "reader-org", "agent-policies", "5657072", "reader", codes.OK},
		{"repo other pin", "reader-org/quality", "quality", "5671009", "other", codes.OK},
		{"repo unpinned", "reader-org/quality", "quality", "", "other", codes.OK},
		{"reader rate limited", "reader-org/quality", "quality", "", "", codes.ResourceExhausted},
		{"reader outside pool", "reader-org/quality", "quality", "", "", codes.FailedPrecondition},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const owner = "reader-org"
			cleanupOrgIssuers(t, owner)
			orgIssuers.Add(owner, absentOrgIssuerEntry())
			identity := strings.ReplaceAll(tc.name, " ", "-")
			key := cacheTrustPolicyKey{owner: owner, repo: tc.repo, identity: identity, readerAppID: readerID}
			t.Cleanup(func() {
				trustPolicies.Remove(key)
				staleTrustPolicies.Remove(key)
				forbiddenPolicies.Remove(key)
			})

			var reads atomic.Int32
			makeManager := func(appID, installID int64, token string) *enumMgr {
				atr := newAppsTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case fmt.Sprintf("/app/installations/%d/access_tokens", installID):
						json.NewEncoder(w).Encode(github.InstallationToken{
							Token: new(token), ExpiresAt: &github.Timestamp{Time: time.Now().Add(time.Minute)},
						})
					case fmt.Sprintf("/repos/%s/%s/contents/.github/chainguard/%s.sts.yaml", owner, tc.repo, identity):
						if appID != readerID {
							t.Error("other app attempted to read the trust policy")
							w.WriteHeader(http.StatusForbidden)
							return
						}
						reads.Add(1)
						if tc.code == codes.ResourceExhausted {
							w.Header().Set("X-RateLimit-Remaining", "0")
							w.WriteHeader(http.StatusForbidden)
							return
						}
						raw := fmt.Sprintf("issuer: %s\nsubject: foo\npermissions:\n  issues: read\n", testGitHubIssuer)
						if tc.pin != "" {
							raw += fmt.Sprintf("app: %q\n", tc.pin)
						}
						json.NewEncoder(w).Encode(github.RepositoryContent{
							Content: new(base64.StdEncoding.EncodeToString([]byte(raw))),
							Type:    new("file"), Encoding: new("base64"),
						})
					default:
						t.Errorf("unexpected GitHub request: %s %s", r.Method, r.URL.Path)
						w.WriteHeader(http.StatusNotFound)
					}
				}))
				return &enumMgr{installs: []ghinstall.Installation{{ID: installID, AppID: appID, Transport: atr}}}
			}
			reader := makeManager(readerID, 11, "reader")
			other := makeManager(otherID, 22, "other")
			managers := []ghinstall.Manager{reader, other} // The first round-robin pick is other.
			pool := &ghinstall.OrgPool{
				M: ghinstall.NewRoundRobin(managers), AppCount: len(managers),
				AppIDs:      map[int64]bool{readerID: true, otherID: true},
				AppManagers: map[int64]ghinstall.Manager{readerID: reader, otherID: other},
			}
			if tc.code == codes.FailedPrecondition {
				delete(pool.AppIDs, readerID)
				delete(pool.AppManagers, readerID)
				pool.M, pool.AppCount = other, 1
			}
			router := ghinstall.NewOrgRouter(map[string]*ghinstall.OrgPool{owner: pool})
			server := NewSecurityTokenServiceServer(router, nil, AppSet{IDs: map[int64]bool{readerID: true, otherID: true}}, nil,
				"octosts", false, "", "agent-policies", "", nil, WithPolicyReaderApp(readerID))

			token, err := server.Exchange(newExchangeContext(t), &pboidc.ExchangeRequest{
				Identity: identity, Scopes: []string{tc.scope},
			})
			if status.Code(err) != tc.code || token.GetToken() != tc.token {
				t.Fatalf("Exchange token = %q, err = %v; want %q, %s", token.GetToken(), err, tc.token, tc.code)
			}
			wantReads := int32(1)
			if tc.code == codes.FailedPrecondition {
				wantReads = 0
			}
			if reads.Load() != wantReads {
				t.Errorf("reader policy requests = %d, want %d", reads.Load(), wantReads)
			}
		})
	}
}
