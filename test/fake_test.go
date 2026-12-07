package test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mikeschinkel/go-ghutil"
	"github.com/mikeschinkel/go-secrets"
)

const (
	testRepo     = "octo/widgets"
	testRepoName = "widgets"
	testClientID = "Iv1.testclient"
	testInstID   = 42
	// bodyMarker is in every error body the fake sends, so a test can show
	// that no error carries a GitHub response body.
	bodyMarker = "BODY-MARKER-SECRET"
	// tokenPrefix starts every token the fake issues.
	tokenPrefix = "ghs_faketoken_"
	// fakeHost is the API host the tests use. It does not resolve: only the
	// fake's own HTTP client, which dials the fake server for every host, can
	// reach it, so a request that arrives proves it went through that client.
	fakeHost = "api.github.fake"
)

// fakeGitHub serves the three App endpoints and records what it sees.
type fakeGitHub struct {
	t      *testing.T
	server *httptest.Server
	key    *rsa.PrivateKey
	prefix string

	// Client dials the fake server for every host.
	Client *http.Client
	// BaseURL is the API base URL the tests hand the minter.
	BaseURL string

	mu sync.Mutex
	// Scripted answers.
	WantIss        string
	LookupStatus   int
	LookupRedirect string
	TokenStatus    map[int]int
	EchoPerms      func(requested map[string]string) map[string]string
	EchoRepos      func() []map[string]string
	RevokeStatus   int
	// Records.
	JWTs        []string
	Requests    int
	TokenBodies []tokenBody
	Issued      []string
	Revoked     []string
	Probes      []string
	Elsewhere   []string
}

type tokenBody struct {
	Repositories []string          `json:"repositories"`
	Permissions  map[string]string `json:"permissions"`
}

func newFakeGitHub(t *testing.T, prefix string) (f *fakeGitHub) {
	t.Helper()
	var err error
	f = &fakeGitHub{t: t, prefix: prefix, TokenStatus: map[int]int{}, WantIss: testClientID}
	f.key, err = rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	f.server = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.server.Close)
	addr := f.server.Listener.Addr().String()
	f.Client = &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}}
	f.BaseURL = "http://" + fakeHost + prefix
	return f
}

// Signer returns a signer over the fake's key.
func (f *fakeGitHub) Signer() secrets.Signer {
	return &testSigner{key: f.key}
}

func (f *fakeGitHub) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Requests++
	w.Header().Set("X-GitHub-Request-Id", "REQ-ABC")
	if r.Host != fakeHost {
		f.Elsewhere = append(f.Elsewhere, r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
		return
	}
	path, ok := strings.CutPrefix(r.URL.Path, f.prefix)
	if !ok {
		f.fail(w, http.StatusNotFound)
		return
	}
	switch {
	case r.Method == http.MethodGet && path == "/repos/"+testRepo+"/installation":
		f.lookup(w, r)
	case r.Method == http.MethodPost && path == fmt.Sprintf("/app/installations/%d/access_tokens", testInstID):
		f.token(w, r)
	case r.Method == http.MethodDelete && path == "/installation/token":
		f.revoke(w, r)
	case r.Method == http.MethodGet && path == "/probe":
		f.Probes = append(f.Probes, r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
	default:
		f.fail(w, http.StatusNotFound)
	}
}

func (f *fakeGitHub) fail(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `{"message":%q}`, bodyMarker)
}

func (f *fakeGitHub) lookup(w http.ResponseWriter, r *http.Request) {
	if !f.checkJWT(r) {
		f.fail(w, http.StatusUnauthorized)
		return
	}
	if f.LookupRedirect != "" {
		w.Header().Set("Location", f.LookupRedirect)
		w.WriteHeader(http.StatusMovedPermanently)
		return
	}
	if f.LookupStatus != 0 {
		f.fail(w, f.LookupStatus)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = fmt.Fprintf(w, `{"id":%d}`, testInstID)
}

func (f *fakeGitHub) token(w http.ResponseWriter, r *http.Request) {
	var body tokenBody
	if !f.checkJWT(r) {
		f.fail(w, http.StatusUnauthorized)
		return
	}
	err := json.NewDecoder(r.Body).Decode(&body)
	if err != nil {
		f.t.Errorf("decoding token request: %v", err)
	}
	n := len(f.TokenBodies)
	f.TokenBodies = append(f.TokenBodies, body)
	if status := f.TokenStatus[n]; status != 0 {
		f.fail(w, status)
		return
	}
	tok := fmt.Sprintf("%s%d", tokenPrefix, n)
	f.Issued = append(f.Issued, tok)
	perms := body.Permissions
	if f.EchoPerms != nil {
		perms = f.EchoPerms(body.Permissions)
	}
	repos := []map[string]string{{"name": testRepoName, "full_name": testRepo}}
	if f.EchoRepos != nil {
		repos = f.EchoRepos()
	}
	resp := map[string]any{
		"token":        tok,
		"expires_at":   time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		"permissions":  perms,
		"repositories": repos,
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(resp)
}

func (f *fakeGitHub) revoke(w http.ResponseWriter, r *http.Request) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || !strings.HasPrefix(tok, tokenPrefix) {
		f.fail(w, http.StatusUnauthorized)
		return
	}
	f.Revoked = append(f.Revoked, tok)
	if f.RevokeStatus != 0 {
		f.fail(w, f.RevokeStatus)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// checkJWT verifies an App JWT: RS256 over the fake's key, iss the client ID,
// iat about a minute back and exp about five minutes ahead.
func (f *fakeGitHub) checkJWT(r *http.Request) (ok bool) {
	jwt, found := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !found {
		f.t.Errorf("request %s %s has no bearer JWT", r.Method, r.URL.Path)
		return false
	}
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		f.t.Errorf("JWT has %d parts", len(parts))
		return false
	}
	header, _ := base64.RawURLEncoding.DecodeString(parts[0])
	if string(header) != `{"alg":"RS256","typ":"JWT"}` {
		f.t.Errorf("JWT header = %s", header)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		f.t.Errorf("decoding JWT signature: %v", err)
		return false
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	err = rsa.VerifyPKCS1v15(&f.key.PublicKey, crypto.SHA256, sum[:], sig)
	if err != nil {
		f.t.Errorf("JWT signature does not verify: %v", err)
		return false
	}
	var claims struct {
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
		Iss string `json:"iss"`
	}
	data, _ := base64.RawURLEncoding.DecodeString(parts[1])
	err = json.Unmarshal(data, &claims)
	if err != nil {
		f.t.Errorf("decoding JWT claims: %v", err)
		return false
	}
	now := time.Now().Unix()
	if claims.Iss != f.WantIss {
		f.t.Errorf("JWT iss = %q, want %q", claims.Iss, f.WantIss)
	}
	if d := now - claims.Iat; d < 55 || d > 70 {
		f.t.Errorf("JWT iat is %ds before now, want about 60", d)
	}
	if d := claims.Exp - now; d < 290 || d > 305 {
		f.t.Errorf("JWT exp is %ds after now, want about 300", d)
	}
	f.JWTs = append(f.JWTs, jwt)
	return true
}

// testSigner signs RS256 in process.
type testSigner struct {
	key *rsa.PrivateKey
}

func (s *testSigner) PublicKey() crypto.PublicKey {
	return &s.key.PublicKey
}

func (s *testSigner) Sign(_ context.Context, alg secrets.Algorithm, data []byte) ([]byte, error) {
	if alg != secrets.RS256 {
		return nil, fmt.Errorf("unsupported algorithm %s", alg)
	}
	sum := sha256.Sum256(data)
	return rsa.SignPKCS1v15(rand.Reader, s.key, crypto.SHA256, sum[:])
}

// testProfile is a GitHub profile naming the test App by client ID.
func testProfile() secrets.Profile {
	return secrets.Profile{
		Name:     "app",
		Provider: ghutil.Provider,
		Params:   json.RawMessage(`{"client_id":"` + testClientID + `"}`),
	}
}

// mintRequest builds a MintRequest against the fake.
func (f *fakeGitHub) mintRequest(caps ...secrets.Capability) secrets.MintRequest {
	return secrets.MintRequest{
		Profile:      testProfile(),
		BaseURL:      f.BaseURL,
		Repo:         testRepo,
		Capabilities: caps,
		Signer:       f.Signer(),
		HTTPClient:   f.Client,
	}
}

// assertNoSecrets fails when err's text holds a token, a JWT or a GitHub
// response body.
func assertNoSecrets(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	msg := err.Error()
	for _, bad := range []string{tokenPrefix, bodyMarker, "eyJ"} {
		if strings.Contains(msg, bad) {
			t.Errorf("error contains %q: %s", bad, msg)
		}
	}
}
