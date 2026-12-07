package ghutil

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/mikeschinkel/go-secrets"
)

const (
	// jwtBackdate puts iat in the past to allow for clock drift, as GitHub's
	// docs recommend.
	jwtBackdate = 60 * time.Second
	// jwtLifetime is how far ahead exp is; GitHub allows at most 10 minutes.
	jwtLifetime = 5 * time.Minute
)

// jwtHeader is the fixed JOSE header of every App JWT.
var jwtHeader = base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))

type jwtClaims struct {
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
	Issuer    string `json:"iss"`
}

// appJWT builds and signs the App JWT as RS256 through signer. The key never
// passes through here: the signer holds it.
func appJWT(ctx context.Context, signer secrets.Signer, issuer string, now time.Time) (token string, err error) {
	var claims []byte
	var input string
	var sig []byte

	if signer == nil {
		err = NewErr(ErrSigningJWT, "reason", "no signer")
		goto end
	}
	claims, err = json.Marshal(jwtClaims{
		IssuedAt:  now.Add(-jwtBackdate).Unix(),
		ExpiresAt: now.Add(jwtLifetime).Unix(),
		Issuer:    issuer,
	})
	if err != nil {
		err = NewErr(ErrSigningJWT, err)
		goto end
	}
	input = jwtHeader + "." + base64.RawURLEncoding.EncodeToString(claims)
	sig, err = signer.Sign(ctx, secrets.RS256, []byte(input))
	if err != nil {
		err = NewErr(ErrSigningJWT, err)
		goto end
	}
	token = input + "." + base64.RawURLEncoding.EncodeToString(sig)

end:
	return token, err
}
