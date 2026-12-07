package ghutil

import (
	"errors"
)

// Layer sentinels name the step of the GitHub App minter an error comes from.
var (
	// ErrAppMinter marks every error the GitHub App minter returns.
	ErrAppMinter = errors.New("github app minter")
	// ErrInstallationLookup marks a failure finding the repo's installation.
	ErrInstallationLookup = errors.New("installation lookup")
	// ErrTokenExchange marks a failure exchanging the App JWT for an
	// installation token.
	ErrTokenExchange = errors.New("installation token exchange")
	// ErrRevoke marks a failure revoking an installation token.
	ErrRevoke = errors.New("installation token revoke")
)

// Category sentinels say what went wrong.
var (
	// ErrInvalidParams means a profile's params are not exactly one of
	// client_id or app_id.
	ErrInvalidParams = errors.New("invalid github app params")
	// ErrUnknownPermission means a capability names a permission GitHub does
	// not define for installation tokens.
	ErrUnknownPermission = errors.New("unknown github permission")
	// ErrInvalidRepo means the repo is not owner/repo.
	ErrInvalidRepo = errors.New("invalid repo")
	// ErrSigningJWT means the signer could not sign the App JWT.
	ErrSigningJWT = errors.New("signing app jwt")
	// ErrHostNotAllowed means a request carrying the App JWT was bound for a
	// host other than the API base URL's.
	ErrHostNotAllowed = errors.New("host not allowed for app jwt")
	// ErrAppNotInstalled means GitHub answered 404: the App is not installed
	// on the repo, or the repo does not exist.
	ErrAppNotInstalled = errors.New("github app not installed on repo")
	// ErrPermissionDenied means GitHub answered 422 to the token exchange,
	// typically because the App lacks a requested permission.
	ErrPermissionDenied = errors.New("github refused the requested permissions")
	// ErrUnexpectedStatus means GitHub answered with a status the step does
	// not accept.
	ErrUnexpectedStatus = errors.New("unexpected github status")
	// ErrRequestFailed means a request did not get an HTTP answer.
	ErrRequestFailed = errors.New("github request failed")
	// ErrInvalidResponse means a successful answer lacked what the step needs.
	ErrInvalidResponse = errors.New("invalid github response")
	// ErrTokenTooWide means GitHub returned a token wider than requested; the
	// minter revoked it.
	ErrTokenTooWide = errors.New("installation token wider than requested")
)
