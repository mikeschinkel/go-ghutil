package ghutil

import (
	"bytes"
	"encoding/json"
	"io"
	"strconv"

	"github.com/mikeschinkel/go-secrets"
)

// Provider is the provider name the GitHub App minter serves, matching
// secrets.Profile.Provider.
const Provider = "github"

// DefaultBaseURL is GitHub's API base URL, used when a profile names none.
const DefaultBaseURL = "https://api.github.com/"

// AppMinter mints GitHub App installation tokens for go-secrets' broker. It
// signs one App JWT per mint through the broker's signer, finds the repo's
// installation, mints one installation token per capability narrowed to the
// one repo, and revokes them. It keeps no state, so one value serves any
// number of brokers.
type AppMinter struct{}

var _ secrets.Minter = (*AppMinter)(nil)

// NewAppMinter returns a GitHub App minter.
func NewAppMinter() *AppMinter {
	return &AppMinter{}
}

// AppParams is the provider-specific part of a GitHub profile, its "params".
// Exactly one of ClientID and AppID is set; GitHub accepts either as the
// JWT's issuer and recommends the client ID.
type AppParams struct {
	// ClientID is the App's client ID.
	ClientID string `json:"client_id,omitempty"`
	// AppID is the App's numeric ID.
	AppID int64 `json:"app_id,omitempty"`
}

// Provider returns "github".
func (m *AppMinter) Provider() string {
	return Provider
}

// DefaultBaseURL returns https://api.github.com/.
func (m *AppMinter) DefaultBaseURL() string {
	return DefaultBaseURL
}

// ValidateProfile checks that the profile's params hold exactly one of
// client_id or app_id and nothing else.
func (m *AppMinter) ValidateProfile(profile secrets.Profile) (err error) {
	_, err = decodeParams(profile.Params)
	if err != nil {
		err = WithErr(err, ErrAppMinter, "profile", profile.Name)
	}
	return err
}

// decodeParams decodes a profile's params, refusing unknown keys, trailing
// data, and anything but exactly one of client_id or app_id.
func decodeParams(raw json.RawMessage) (p AppParams, err error) {
	var dec *json.Decoder
	var extra json.RawMessage

	if len(bytes.TrimSpace(raw)) == 0 {
		err = NewErr(ErrInvalidParams, "reason", "params missing")
		goto end
	}
	dec = json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	err = dec.Decode(&p)
	if err != nil {
		err = NewErr(ErrInvalidParams, err)
		goto end
	}
	err = dec.Decode(&extra)
	if err != io.EOF {
		err = NewErr(ErrInvalidParams, "reason", "trailing data")
		goto end
	}
	err = nil
	switch {
	case p.ClientID != "" && p.AppID != 0:
		err = NewErr(ErrInvalidParams, "reason", "both client_id and app_id")
	case p.ClientID == "" && p.AppID == 0:
		err = NewErr(ErrInvalidParams, "reason", "neither client_id nor app_id")
	case p.AppID < 0:
		err = NewErr(ErrInvalidParams, "reason", "app_id is negative")
	}

end:
	return p, err
}

// issuer returns the JWT issuer the params name.
func (p AppParams) issuer() (iss string) {
	iss = p.ClientID
	if iss == "" {
		iss = strconv.FormatInt(p.AppID, 10)
	}
	return iss
}
