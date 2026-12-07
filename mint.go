package ghutil

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/go-github/v93/github"
	"github.com/mikeschinkel/go-secrets"
)

const (
	endpointInstallation = "GET repos/{owner}/{repo}/installation"
	endpointAccessTokens = "POST app/installations/{installation_id}/access_tokens"
	endpointRevoke       = "DELETE installation/token"
)

// Mint signs one App JWT through req.Signer, finds the repo's installation,
// and mints one installation token per capability, each narrowed to the one
// repo and the capability's permissions. A token GitHub returns wider than
// asked is revoked and refused. If a capability fails, Mint returns the
// credentials it already minted with the error, so the broker revokes them.
// The JWT is dropped when Mint returns.
func (m *AppMinter) Mint(ctx context.Context, req secrets.MintRequest) (creds []*secrets.Credential, err error) {
	var params AppParams
	var owner, name string
	var perms []*github.InstallationPermissions
	var jwt string
	var client *github.Client
	var installationID int64
	var cred *secrets.Credential
	var i int

	params, err = decodeParams(req.Profile.Params)
	if err != nil {
		goto end
	}
	owner, name, err = splitRepo(req.Repo)
	if err != nil {
		goto end
	}
	perms, err = capabilityPermissions(req.Capabilities)
	if err != nil {
		goto end
	}
	jwt, err = appJWT(ctx, req.Signer, params.issuer(), time.Now())
	if err != nil {
		goto end
	}
	client, err = jwtClient(req.HTTPClient, req.BaseURL, jwt)
	if err != nil {
		goto end
	}
	installationID, err = findInstallation(ctx, client, owner, name)
	if err != nil {
		goto end
	}
	for i = range req.Capabilities {
		cred, err = mintOne(ctx, mintOneArgs{
			client:         client,
			httpClient:     req.HTTPClient,
			baseURL:        req.BaseURL,
			installationID: installationID,
			repo:           req.Repo,
			repoName:       name,
			capability:     req.Capabilities[i],
			permissions:    perms[i],
		})
		if err != nil {
			goto end
		}
		creds = append(creds, cred)
	}

end:
	if err != nil {
		err = WithErr(err, ErrAppMinter, "repo", req.Repo)
	}
	return creds, err
}

// splitRepo splits owner/repo.
func splitRepo(repo string) (owner, name string, err error) {
	var ok bool

	owner, name, ok = strings.Cut(repo, "/")
	if !ok || owner == "" || name == "" || strings.Contains(name, "/") {
		err = NewErr(ErrInvalidRepo, "repo", repo)
	}
	return owner, name, err
}

// capabilityPermissions maps every capability's permissions before any
// request goes out, so an unknown name costs no signature and no request.
func capabilityPermissions(caps []secrets.Capability) (perms []*github.InstallationPermissions, err error) {
	var c secrets.Capability
	var p *github.InstallationPermissions

	for _, c = range caps {
		p, err = installationPermissions(c.Permissions)
		if err != nil {
			err = WithErr(err, "capability", c.Name)
			perms = nil
			goto end
		}
		perms = append(perms, p)
	}

end:
	return perms, err
}

// jwtClient builds a go-github client over a copy of the broker's client whose
// transport adds the JWT for the API host only. The base URL is used as given.
func jwtClient(httpClient *http.Client, baseURL, jwt string) (client *github.Client, err error) {
	var hc http.Client
	var u *url.URL

	u, err = url.Parse(baseURL)
	if err != nil {
		err = NewErr(ErrRequestFailed, "base_url", baseURL, err)
		goto end
	}
	if httpClient != nil {
		hc = *httpClient
	}
	hc.Transport = &bearerTransport{token: jwt, baseURL: u, base: hc.Transport}
	client, err = newGitHubClient(&hc, baseURL)

end:
	return client, err
}

// newGitHubClient builds a go-github client over hc for baseURL.
func newGitHubClient(hc *http.Client, baseURL string) (client *github.Client, err error) {
	client, err = github.NewClient(github.WithHTTPClient(hc), github.WithURLs(&baseURL, nil))
	if err != nil {
		err = NewErr(ErrRequestFailed, "base_url", baseURL, err)
	}
	return client, err
}

// findInstallation looks up the App's installation on the repo.
func findInstallation(ctx context.Context, client *github.Client, owner, name string) (id int64, err error) {
	var inst *github.Installation
	var resp *github.Response

	inst, resp, err = client.Apps.GetRepositoryInstallation(ctx, owner, name)
	if err != nil {
		err = githubErr(ErrInstallationLookup, endpointInstallation, resp, err, ErrAppNotInstalled, nil)
		goto end
	}
	id = inst.GetID()
	if id == 0 {
		err = NewErr(ErrInvalidResponse, ErrInstallationLookup, "endpoint", endpointInstallation, "reason", "no installation id")
		goto end
	}

end:
	return id, err
}

type mintOneArgs struct {
	client         *github.Client
	httpClient     *http.Client
	baseURL        string
	installationID int64
	repo           string
	repoName       string
	capability     secrets.Capability
	permissions    *github.InstallationPermissions
}

// mintOne exchanges the JWT for one installation token narrowed to the repo
// and the capability's permissions, revoking and refusing it if GitHub
// returned it wider than asked.
func mintOne(ctx context.Context, args mintOneArgs) (cred *secrets.Credential, err error) {
	var tok *github.InstallationToken
	var resp *github.Response
	var narrowErr error

	tok, resp, err = args.client.Apps.CreateInstallationToken(ctx, args.installationID, &github.InstallationTokenOptions{
		Repositories: []string{args.repoName},
		Permissions:  args.permissions,
	})
	if err != nil {
		err = githubErr(ErrTokenExchange, endpointAccessTokens, resp, err, nil, ErrPermissionDenied)
		goto end
	}
	if tok.GetToken() == "" {
		err = NewErr(ErrInvalidResponse, ErrTokenExchange, "endpoint", endpointAccessTokens, "reason", "no token")
		goto end
	}
	cred, err = secrets.NewCredential(secrets.CredentialArgs{
		Token:      tok.GetToken(),
		Scheme:     "Bearer",
		BaseURL:    args.baseURL,
		Capability: args.capability.Name,
		Repo:       args.repo,
		ExpiresAt:  tok.GetExpiresAt().Time,
		Minted:     true,
	})
	if err != nil {
		err = NewErr(ErrInvalidResponse, ErrTokenExchange, "endpoint", endpointAccessTokens, err)
		goto end
	}
	narrowErr = checkNarrowed(tok, args.capability.Permissions, args.repo)
	if narrowErr != nil {
		err = CombineErrs([]error{
			narrowErr,
			revoke(ctx, args.httpClient, cred),
		})
		cred = nil
		goto end
	}

end:
	if err != nil {
		err = WithErr(err, "capability", args.capability.Name)
	}
	return cred, err
}
