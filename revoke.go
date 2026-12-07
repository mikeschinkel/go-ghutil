package ghutil

import (
	"context"
	"net/http"

	"github.com/google/go-github/v93/github"
	"github.com/mikeschinkel/go-secrets"
)

// Revoke revokes an installation token with DELETE installation/token,
// authorized as the token itself, through the broker's HTTP client. Any answer
// but 204 is an error.
func (m *AppMinter) Revoke(ctx context.Context, req secrets.RevokeRequest) (err error) {
	err = revoke(ctx, req.HTTPClient, req.Credential)
	if err != nil {
		err = WithErr(err, ErrAppMinter)
	}
	return err
}

// revoke sends the revoke through a copy of httpClient whose transport is
// wrapped by the credential's, keeping the client's other fields.
func revoke(ctx context.Context, httpClient *http.Client, cred *secrets.Credential) (err error) {
	var hc http.Client
	var client *github.Client
	var resp *github.Response

	if cred == nil {
		err = NewErr(ErrRevoke, "reason", "no credential")
		goto end
	}
	if httpClient != nil {
		hc = *httpClient
	}
	hc.Transport = cred.Transport(hc.Transport)
	client, err = newGitHubClient(&hc, cred.BaseURL())
	if err != nil {
		err = WithErr(err, ErrRevoke)
		goto end
	}
	resp, err = client.Apps.RevokeInstallationToken(ctx)
	if err != nil {
		err = githubErr(ErrRevoke, endpointRevoke, resp, err, nil, nil)
		goto end
	}
	if resp.StatusCode != http.StatusNoContent {
		err = NewErr(ErrUnexpectedStatus, ErrRevoke,
			"endpoint", endpointRevoke,
			"status", resp.StatusCode,
			"request_id", resp.Header.Get(requestIDHeader),
		)
		goto end
	}

end:
	if err != nil && cred != nil {
		err = WithErr(err, "capability", cred.Capability(), "repo", cred.Repo())
	}
	return err
}
