package test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/mikeschinkel/go-ghutil"
	"github.com/mikeschinkel/go-secrets"
)

var _ secrets.Minter = (*ghutil.AppMinter)(nil)

func TestProviderAndDefaultBaseURL(t *testing.T) {
	m := ghutil.NewAppMinter()
	if got := m.Provider(); got != "github" {
		t.Errorf("Provider() = %q, want github", got)
	}
	if got := m.DefaultBaseURL(); got != "https://api.github.com/" {
		t.Errorf("DefaultBaseURL() = %q", got)
	}
}

func TestValidateProfile(t *testing.T) {
	tests := []struct {
		name   string
		params string
		ok     bool
	}{
		{name: "client id", params: `{"client_id":"Iv1.abc"}`, ok: true},
		{name: "app id", params: `{"app_id":12345}`, ok: true},
		{name: "missing", params: ``},
		{name: "empty object", params: `{}`},
		{name: "both", params: `{"client_id":"Iv1.abc","app_id":12345}`},
		{name: "unknown key", params: `{"client_id":"Iv1.abc","installation_id":7}`},
		{name: "negative app id", params: `{"app_id":-1}`},
		{name: "trailing data", params: `{"app_id":1} {"app_id":2}`},
		{name: "not an object", params: `"Iv1.abc"`},
	}
	m := ghutil.NewAppMinter()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := testProfile()
			p.Params = json.RawMessage(tt.params)
			err := m.ValidateProfile(p)
			if tt.ok && err != nil {
				t.Errorf("ValidateProfile() = %v, want nil", err)
			}
			if !tt.ok && !errors.Is(err, ghutil.ErrInvalidParams) {
				t.Errorf("ValidateProfile() = %v, want ErrInvalidParams", err)
			}
		})
	}
}

func TestMintSignsOneJWTAndNarrowsEachToken(t *testing.T) {
	f := newFakeGitHub(t, "")
	creds, err := ghutil.NewAppMinter().Mint(context.Background(), f.mintRequest(ghutil.Trigger(), ghutil.Watch()))
	if err != nil {
		t.Fatalf("Mint() = %v", err)
	}
	if len(f.JWTs) != 3 {
		t.Fatalf("fake saw %d JWT requests, want 3 (lookup and two exchanges)", len(f.JWTs))
	}
	for _, jwt := range f.JWTs[1:] {
		if jwt != f.JWTs[0] {
			t.Errorf("Mint signed more than one JWT")
		}
	}
	want := []tokenBody{
		{Repositories: []string{testRepoName}, Permissions: map[string]string{"actions": "write"}},
		{Repositories: []string{testRepoName}, Permissions: map[string]string{"actions": "read"}},
	}
	if !reflect.DeepEqual(f.TokenBodies, want) {
		t.Errorf("token requests = %+v, want %+v", f.TokenBodies, want)
	}
	if len(creds) != 2 {
		t.Fatalf("Mint() returned %d credentials, want 2", len(creds))
	}
	for i, name := range []string{"trigger", "watch"} {
		c := creds[i]
		if c.Capability() != name || c.Repo() != testRepo || !c.Minted() {
			t.Errorf("credential %d = %v", i, c)
		}
		if c.BaseURL() != f.BaseURL {
			t.Errorf("credential %d base URL = %q, want %q", i, c.BaseURL(), f.BaseURL)
		}
		if d := time.Until(c.ExpiresAt()); d < 55*time.Minute || d > time.Hour {
			t.Errorf("credential %d expires in %v, want about an hour", i, d)
		}
	}
}

func TestMintAcceptsAppID(t *testing.T) {
	f := newFakeGitHub(t, "")
	f.WantIss = "98765"
	req := f.mintRequest(ghutil.Watch())
	req.Profile.Params = json.RawMessage(`{"app_id":98765}`)
	_, err := ghutil.NewAppMinter().Mint(context.Background(), req)
	if err != nil {
		t.Fatalf("Mint() = %v", err)
	}
}

func TestMintRefusesUnknownPermissionBeforeAnyRequest(t *testing.T) {
	f := newFakeGitHub(t, "")
	signer := &countingSigner{Signer: f.Signer()}
	req := f.mintRequest(ghutil.Watch(), secrets.Capability{Name: "odd", Permissions: map[string]string{"not_a_permission": "read"}})
	req.Signer = signer
	creds, err := ghutil.NewAppMinter().Mint(context.Background(), req)
	if !errors.Is(err, ghutil.ErrUnknownPermission) {
		t.Fatalf("Mint() = %v, want ErrUnknownPermission", err)
	}
	if len(creds) != 0 || f.Requests != 0 || signer.calls != 0 {
		t.Errorf("Mint() sent %d requests and %d signatures, returned %d credentials; want none", f.Requests, signer.calls, len(creds))
	}
}

func TestMintMapsNotInstalled(t *testing.T) {
	f := newFakeGitHub(t, "")
	f.LookupStatus = http.StatusNotFound
	_, err := ghutil.NewAppMinter().Mint(context.Background(), f.mintRequest(ghutil.Watch()))
	if !errors.Is(err, ghutil.ErrAppNotInstalled) || !errors.Is(err, ghutil.ErrInstallationLookup) {
		t.Fatalf("Mint() = %v, want ErrAppNotInstalled", err)
	}
	assertNoSecrets(t, err)
	assertStatus(t, err, http.StatusNotFound)
}

func TestMintMapsPermissionDenied(t *testing.T) {
	f := newFakeGitHub(t, "")
	f.TokenStatus[0] = http.StatusUnprocessableEntity
	creds, err := ghutil.NewAppMinter().Mint(context.Background(), f.mintRequest(ghutil.Trigger()))
	if !errors.Is(err, ghutil.ErrPermissionDenied) || !errors.Is(err, ghutil.ErrTokenExchange) {
		t.Fatalf("Mint() = %v, want ErrPermissionDenied", err)
	}
	if len(creds) != 0 {
		t.Errorf("Mint() returned %d credentials, want 0", len(creds))
	}
	assertNoSecrets(t, err)
	assertStatus(t, err, http.StatusUnprocessableEntity)
}

func TestMintRevokesTooWideToken(t *testing.T) {
	tests := []struct {
		name      string
		perms     func(map[string]string) map[string]string
		repos     func() []map[string]string
		tooWide   bool
		wantCreds int
	}{
		{
			name: "extra permission",
			perms: func(map[string]string) map[string]string {
				return map[string]string{"actions": "read", "contents": "write"}
			},
			tooWide: true,
		},
		{
			name:    "higher level",
			perms:   func(map[string]string) map[string]string { return map[string]string{"actions": "write"} },
			tooWide: true,
		},
		{
			name:    "permissions not echoed",
			perms:   func(map[string]string) map[string]string { return nil },
			tooWide: true,
		},
		{
			name: "extra repository",
			repos: func() []map[string]string {
				return []map[string]string{{"name": testRepoName, "full_name": testRepo}, {"name": "other", "full_name": "octo/other"}}
			},
			tooWide: true,
		},
		{
			name:    "no repositories",
			repos:   func() []map[string]string { return nil },
			tooWide: true,
		},
		{
			name:    "different repository",
			repos:   func() []map[string]string { return []map[string]string{{"name": "other", "full_name": "octo/other"}} },
			tooWide: true,
		},
		{
			name: "metadata read is tolerated",
			perms: func(map[string]string) map[string]string {
				return map[string]string{"actions": "read", "metadata": "read"}
			},
			wantCreds: 1,
		},
		{
			name:      "narrower is accepted",
			perms:     func(map[string]string) map[string]string { return map[string]string{} },
			wantCreds: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeGitHub(t, "")
			f.EchoPerms = tt.perms
			f.EchoRepos = tt.repos
			creds, err := ghutil.NewAppMinter().Mint(context.Background(), f.mintRequest(ghutil.Watch()))
			if tt.tooWide {
				if !errors.Is(err, ghutil.ErrTokenTooWide) {
					t.Fatalf("Mint() = %v, want ErrTokenTooWide", err)
				}
				if !reflect.DeepEqual(f.Revoked, f.Issued) {
					t.Errorf("revoked %v, want the issued %v", f.Revoked, f.Issued)
				}
				assertNoSecrets(t, err)
			} else if err != nil {
				t.Fatalf("Mint() = %v", err)
			}
			if len(creds) != tt.wantCreds {
				t.Errorf("Mint() returned %d credentials, want %d", len(creds), tt.wantCreds)
			}
		})
	}
}

func TestMintReturnsMintedOnPartialFailure(t *testing.T) {
	f := newFakeGitHub(t, "")
	f.TokenStatus[1] = http.StatusInternalServerError
	creds, err := ghutil.NewAppMinter().Mint(context.Background(), f.mintRequest(ghutil.Trigger(), ghutil.Watch()))
	if !errors.Is(err, ghutil.ErrUnexpectedStatus) || !errors.Is(err, ghutil.ErrTokenExchange) {
		t.Fatalf("Mint() = %v, want ErrUnexpectedStatus", err)
	}
	if len(creds) != 1 || creds[0].Capability() != "trigger" {
		t.Fatalf("Mint() returned %v, want the trigger credential", creds)
	}
	assertNoSecrets(t, err)
}

func TestJWTNeverLeavesAPIHost(t *testing.T) {
	f := newFakeGitHub(t, "")
	f.LookupRedirect = "http://elsewhere.fake/repos/" + testRepo + "/installation"
	_, err := ghutil.NewAppMinter().Mint(context.Background(), f.mintRequest(ghutil.Watch()))
	if !errors.Is(err, ghutil.ErrHostNotAllowed) {
		t.Fatalf("Mint() = %v, want ErrHostNotAllowed", err)
	}
	if len(f.Elsewhere) != 0 {
		t.Errorf("the other host received %d requests", len(f.Elsewhere))
	}
	assertNoSecrets(t, err)
}

func TestEnterpriseBaseURLUsedAsGiven(t *testing.T) {
	f := newFakeGitHub(t, "/api/v3")
	creds, err := ghutil.NewAppMinter().Mint(context.Background(), f.mintRequest(ghutil.Watch()))
	if err != nil {
		t.Fatalf("Mint() = %v", err)
	}
	if len(creds) != 1 {
		t.Fatalf("Mint() returned %d credentials, want 1", len(creds))
	}
	err = ghutil.NewAppMinter().Revoke(context.Background(), secrets.RevokeRequest{Credential: creds[0], HTTPClient: f.Client})
	if err != nil {
		t.Fatalf("Revoke() = %v", err)
	}
	if len(f.Revoked) != 1 {
		t.Errorf("revoked %d tokens, want 1", len(f.Revoked))
	}
}

func TestRevoke(t *testing.T) {
	t.Run("204 through the broker's client as the token", func(t *testing.T) {
		f := newFakeGitHub(t, "")
		creds, err := ghutil.NewAppMinter().Mint(context.Background(), f.mintRequest(ghutil.Trigger(), ghutil.Watch()))
		if err != nil {
			t.Fatalf("Mint() = %v", err)
		}
		for _, c := range creds {
			err = ghutil.NewAppMinter().Revoke(context.Background(), secrets.RevokeRequest{Credential: c, HTTPClient: f.Client})
			if err != nil {
				t.Errorf("Revoke(%s) = %v", c.Capability(), err)
			}
		}
		if !reflect.DeepEqual(f.Revoked, f.Issued) {
			t.Errorf("revoked %v, want %v", f.Revoked, f.Issued)
		}
	})
	t.Run("failure is reported", func(t *testing.T) {
		f := newFakeGitHub(t, "")
		creds, err := ghutil.NewAppMinter().Mint(context.Background(), f.mintRequest(ghutil.Watch()))
		if err != nil {
			t.Fatalf("Mint() = %v", err)
		}
		f.RevokeStatus = http.StatusInternalServerError
		err = ghutil.NewAppMinter().Revoke(context.Background(), secrets.RevokeRequest{Credential: creds[0], HTTPClient: f.Client})
		if !errors.Is(err, ghutil.ErrRevoke) || !errors.Is(err, ghutil.ErrUnexpectedStatus) {
			t.Fatalf("Revoke() = %v, want ErrRevoke", err)
		}
		assertNoSecrets(t, err)
		assertStatus(t, err, http.StatusInternalServerError)
	})
	t.Run("a success status other than 204 is an error", func(t *testing.T) {
		f := newFakeGitHub(t, "")
		creds, err := ghutil.NewAppMinter().Mint(context.Background(), f.mintRequest(ghutil.Watch()))
		if err != nil {
			t.Fatalf("Mint() = %v", err)
		}
		f.RevokeStatus = http.StatusOK
		err = ghutil.NewAppMinter().Revoke(context.Background(), secrets.RevokeRequest{Credential: creds[0], HTTPClient: f.Client})
		if !errors.Is(err, ghutil.ErrUnexpectedStatus) {
			t.Fatalf("Revoke() = %v, want ErrUnexpectedStatus", err)
		}
	})
}

func TestCapabilities(t *testing.T) {
	trigger := ghutil.Trigger()
	if trigger.Name != "trigger" || !reflect.DeepEqual(trigger.Permissions, map[string]string{"actions": "write"}) {
		t.Errorf("Trigger() = %+v", trigger)
	}
	watch := ghutil.Watch()
	if watch.Name != "watch" || !reflect.DeepEqual(watch.Permissions, map[string]string{"actions": "read"}) {
		t.Errorf("Watch() = %+v", watch)
	}
	trigger.Permissions["contents"] = "write"
	if len(ghutil.Trigger().Permissions) != 1 {
		t.Errorf("changing one Trigger() value changed the next")
	}
}

// assertStatus fails unless err's metadata carries the HTTP status and the
// GitHub request ID.
func assertStatus(t *testing.T, err error, status int) {
	t.Helper()
	got, ok := ghutil.ErrValue[int](err, "status")
	if !ok || got != status {
		t.Errorf("error status = %d (found %t), want %d: %v", got, ok, status, err)
	}
	id, ok := ghutil.ErrValue[string](err, "request_id")
	if !ok || id != "REQ-ABC" {
		t.Errorf("error request_id = %q (found %t), want REQ-ABC", id, ok)
	}
}

// countingSigner counts signatures.
type countingSigner struct {
	secrets.Signer
	calls int
}

func (s *countingSigner) Sign(ctx context.Context, alg secrets.Algorithm, data []byte) ([]byte, error) {
	s.calls++
	return s.Signer.Sign(ctx, alg, data)
}
