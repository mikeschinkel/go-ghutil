package test

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/mikeschinkel/go-ghutil"
	"github.com/mikeschinkel/go-secrets"
)

// TestBrokerMintsAndReleasesThroughAppMinter registers the minter with
// go-secrets' broker, mints both capabilities from a PEM source, uses one
// credential, and releases the lease.
func TestBrokerMintsAndReleasesThroughAppMinter(t *testing.T) {
	f := newFakeGitHub(t, "")
	keyPath := filepath.Join(t.TempDir(), "app.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(f.key)})
	err := os.WriteFile(keyPath, pemBytes, 0o600)
	if err != nil {
		t.Fatalf("writing key: %v", err)
	}
	profile := testProfile()
	profile.BaseURL = f.BaseURL
	profile.Source = "file://" + keyPath
	profile.Presence = secrets.PresenceNone
	profile.AllowUnverified = true
	profile.Repos = []string{"octo/*"}

	broker, err := secrets.NewBroker(secrets.BrokerArgs{
		Profiles:   []secrets.Profile{profile},
		Minters:    []secrets.Minter{ghutil.NewAppMinter()},
		HTTPClient: f.Client,
	})
	if err != nil {
		t.Fatalf("NewBroker() = %v", err)
	}
	ctx := context.Background()
	lease, err := broker.Mint(ctx, secrets.MintArgs{
		Provider:     ghutil.Provider,
		BaseURL:      f.BaseURL,
		Repo:         testRepo,
		Capabilities: []secrets.Capability{ghutil.Trigger(), ghutil.Watch()},
	})
	if err != nil {
		t.Fatalf("broker.Mint() = %v", err)
	}
	if len(f.JWTs) != 3 || f.JWTs[0] != f.JWTs[2] {
		t.Errorf("broker mint used %d JWT requests and more than one JWT", len(f.JWTs))
	}

	cred, err := lease.Credential("watch")
	if err != nil {
		t.Fatalf("lease.Credential(watch) = %v", err)
	}
	probe, err := http.NewRequestWithContext(ctx, http.MethodGet, f.BaseURL+"/probe", nil)
	if err != nil {
		t.Fatalf("building probe: %v", err)
	}
	resp, err := (&http.Client{Transport: cred.Transport(f.Client.Transport)}).Do(probe)
	if err != nil {
		t.Fatalf("probe = %v", err)
	}
	_ = resp.Body.Close()
	if want := []string{"Bearer " + f.Issued[1]}; !reflect.DeepEqual(f.Probes, want) {
		t.Errorf("probe saw %v, want the watch token", f.Probes)
	}

	err = lease.Release(ctx)
	if err != nil {
		t.Fatalf("lease.Release() = %v", err)
	}
	if !reflect.DeepEqual(f.Revoked, f.Issued) {
		t.Errorf("revoked %v, want %v", f.Revoked, f.Issued)
	}
}

// TestBrokerRejectsBadParams shows the broker refuses a profile the minter
// rejects.
func TestBrokerRejectsBadParams(t *testing.T) {
	profile := testProfile()
	profile.Params = nil
	profile.Source = "env://GHUTIL_TEST_UNUSED"
	profile.Presence = secrets.PresenceNone
	profile.Repos = []string{"octo/*"}
	_, err := secrets.NewBroker(secrets.BrokerArgs{
		Profiles: []secrets.Profile{profile},
		Minters:  []secrets.Minter{ghutil.NewAppMinter()},
	})
	if err == nil {
		t.Fatal("NewBroker() = nil, want an error for missing params")
	}
}
