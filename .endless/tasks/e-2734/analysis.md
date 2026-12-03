# Prior-art findings (read 2026-12-02 during go-secrets E-2730's planning; source read over the GitHub API, nothing copied)

## google/go-github (latest v93.0.0, module `github.com/google/go-github/v93/github`, requires go 1.26)
- Constructor is `NewClient(opts ...ClientOptionsFunc) (*Client, error)` with `WithHTTPClient`, `WithTransport`, `WithAuthToken`, `WithURLs`, `WithEnterpriseURLs`; `Client.Clone(opts...)` reuses the base transport.
- `AppsService.GetRepositoryInstallation(ctx, owner, repo)`; `AppsService.CreateInstallationToken(ctx, id, *InstallationTokenOptions)` where options are `{RepositoryIDs []int64; Repositories []string; Permissions *InstallationPermissions}`; `AppsService.RevokeInstallationToken(ctx)` sends DELETE `installation/token` and needs the installation token itself as auth, not the JWT.
- `InstallationPermissions` is a struct of `*string` fields, so the caller's `map[string]string` permissions (Q3 B) must be mapped onto it, refusing unknown names. `InstallationToken` echoes `Permissions` and `Repositories` but does not decode `repository_selection`.
- `WithAuthToken` sets `Authorization: Bearer` only for the configured base and upload origins.
- `WithEnterpriseURLs` appends `api/v3/` unless the path already has it or the host starts with `api.`; `WithURLs` appends nothing.
- Sends `X-Github-Api-Version: 2022-11-28` by default; `WithVersion` overrides per request within 2022-11-28 to 2026-03-10.

## bradleyfalzon/ghinstallation v2.19.0 (Apache 2.0: learn from, do not copy)
- JWT: `iat` = now−30s, `exp` = iat+2min, `iss` = numeric app ID only (client-ID support is an open issue). Signs a fresh JWT per request.
- Its `Signer` receives the claims and returns the compact JWT.
- Refreshes 1 minute before expiry; never revokes; never checks that granted permissions match the request.
- Defects to avoid: it mutates the caller's request headers in `RoundTrip`; it races on a shared apps transport's fields; it leaks the response body on non-2xx.

## GitHub REST facts
- JWT must be RS256; `exp` at most 10 minutes ahead; docs recommend `iat` 60s in the past; `iss` may be the client ID (recommended) or the app ID, which are different values.
- Installation tokens last 1 hour. The access-tokens response echoes `permissions`, `repository_selection` and `repositories`, so the minter can verify that narrowing happened and should refuse (and revoke) a token that came back wider than asked.
- Omitting `permissions` grants every App permission and omitting repositories grants every repository in the installation, with no error. go-secrets' broker refuses such requests too, but the minter should not rely on that alone.
- Enterprise-account installation tokens cannot be narrowed.
- GET `repos/{owner}/{repo}/installation` can return 301 for a renamed or transferred repo.
- Since 2026-04-27 GitHub is rolling out stateless installation tokens (`ghs_APPID_JWT`) that are not 40 characters; assume no length. Whether revocation differs for them is unconfirmed.
- The exact error for requesting a permission the App lacks is unconfirmed (believed to be 422).
