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
	"github.com/bradleyfalzon/ghinstallation/v2"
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
		name, scope, repo, app, pattern, token string
		code                                   codes.Code
		singleApp, readerOutsidePool           bool
	}{
		{name: "org reader pin", scope: "reader-org", repo: "agent-policies", app: "5657072", token: "reader"},
		{name: "repo other pin", scope: "reader-org/quality", repo: "quality", app: "5671009", token: "other"},
		{name: "repo other pattern", scope: "reader-org/quality", repo: "quality", pattern: "other", token: "other"},
		{name: "repo unpinned", scope: "reader-org/quality", repo: "quality", code: codes.FailedPrecondition},
		{name: "single app unpinned", scope: "reader-org/quality", repo: "quality", token: "reader", singleApp: true},
		{name: "reader rate limited", scope: "reader-org/quality", repo: "quality", code: codes.ResourceExhausted},
		{name: "reader outside pool", scope: "reader-org/quality", repo: "quality", code: codes.FailedPrecondition, readerOutsidePool: true},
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

			var reads, exchangeMints atomic.Int32
			makeManager := func(appID, installID int64, token string) *enumMgr {
				atr := newAppsTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case fmt.Sprintf("/app/installations/%d/access_tokens", installID):
						var options github.InstallationTokenOptions
						if err := json.NewDecoder(r.Body).Decode(&options); err != nil {
							t.Errorf("decode token mint request: %v", err)
							w.WriteHeader(http.StatusBadRequest)
							return
						}
						if options.Permissions != nil && options.Permissions.Issues != nil {
							exchangeMints.Add(1)
						}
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
						if tc.app != "" {
							raw += fmt.Sprintf("app: %q\n", tc.app)
						}
						if tc.pattern != "" {
							raw += fmt.Sprintf("app_pattern: %q\n", tc.pattern)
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
			managers := []ghinstall.Manager{reader, other}
			pool := &ghinstall.OrgPool{
				M: ghinstall.NewRoundRobin(managers), AppCount: len(managers),
				AppIDs:      map[int64]bool{readerID: true, otherID: true},
				AppManagers: map[int64]ghinstall.Manager{readerID: reader, otherID: other},
			}
			apps := AppSet{
				IDs:   map[int64]bool{readerID: true, otherID: true},
				Names: map[string]int64{"reader": readerID, "other": otherID},
			}
			if tc.readerOutsidePool {
				delete(pool.AppIDs, readerID)
				delete(pool.AppManagers, readerID)
				pool.M, pool.AppCount = other, 1
			}
			if tc.singleApp {
				delete(apps.IDs, otherID)
				delete(apps.Names, "other")
				delete(pool.AppIDs, otherID)
				delete(pool.AppManagers, otherID)
				pool.M, pool.AppCount = reader, 1
			}
			router := ghinstall.NewOrgRouter(map[string]*ghinstall.OrgPool{owner: pool})
			server := NewSecurityTokenServiceServer(router, nil, apps, nil,
				"octosts", false, "", "agent-policies", "", nil, WithPolicyReaderApp(readerID))

			token, err := server.Exchange(newExchangeContext(t), &pboidc.ExchangeRequest{
				Identity: identity, Scopes: []string{tc.scope},
			})
			if status.Code(err) != tc.code || token.GetToken() != tc.token {
				t.Fatalf("Exchange token = %q, err = %v; want %q, %s", token.GetToken(), err, tc.token, tc.code)
			}
			wantReads := int32(1)
			if tc.readerOutsidePool {
				wantReads = 0
			}
			if reads.Load() != wantReads {
				t.Errorf("reader policy requests = %d, want %d", reads.Load(), wantReads)
			}
			var wantExchangeMints int32
			if tc.code == codes.OK {
				wantExchangeMints = 1
			}
			if got := exchangeMints.Load(); got != wantExchangeMints {
				t.Errorf("exchange token mints = %d, want %d", got, wantExchangeMints)
			}
		})
	}
}

func TestPolicyReaderDoesNotRetryMintThroughPool(t *testing.T) {
	previous := http.DefaultClient
	http.DefaultClient = &http.Client{Transport: auditRevokeTransport{}}
	t.Cleanup(func() { http.DefaultClient = previous })

	const readerAppID = 5657072
	for _, tc := range []struct {
		name   string
		reader func(*testing.T, *atomic.Int32) *ghinstallation.AppsTransport
		want   codes.Code
	}{
		{name: "unreadable repository", reader: newUnreadableRepoTransport, want: codes.NotFound},
		{
			name: "rate limited",
			reader: func(t *testing.T, mints *atomic.Int32) *ghinstallation.AppsTransport {
				return newRateLimitedMintTransport(t, mints, http.StatusForbidden, map[string]string{"Retry-After": "60"}, "")
			},
			want: codes.ResourceExhausted,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := unreadableKey(t, "dedicated-reader-"+strings.ReplaceAll(tc.name, " ", "-"))
			key.readerAppID = readerAppID
			t.Cleanup(func() {
				trustPolicies.Remove(key)
				staleTrustPolicies.Remove(key)
				forbiddenPolicies.Remove(key)
			})

			var mints atomic.Int32
			reader := tc.reader(t, &mints)
			pool := &ghinstall.OrgPool{
				M:        &sequentialInstallMgr{transports: []*ghinstallation.AppsTransport{reader, newReadablePolicyTransport(t)}},
				AppCount: 2,
			}
			s := &sts{policyReaderAppID: readerAppID}
			_, id, err := s.lookupTrustPolicyWithRetry(t.Context(), pool, reader, 1234, key.owner, key.owner+"/"+key.repo, key.identity, key, &TrustPolicy{})
			if id != 1234 || status.Code(err) != tc.want {
				t.Fatalf("lookupTrustPolicyWithRetry = installation %d, %v; want installation 1234, %s", id, err, tc.want)
			}
			if got := mints.Load(); got != 1 {
				t.Errorf("reader token mints = %d, want 1", got)
			}
		})
	}
}
