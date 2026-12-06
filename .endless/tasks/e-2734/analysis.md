# Why this shape (decided with Mike on 2026-12-03)

- **Root package (Q1, decided after Mike's correction):** I had listed "programs that import ghutil only to dispatch compile in go-secrets" as a con of the root package. Mike pointed out that the linker drops code a program never reaches, so that isn't a cost. With it gone, a subpackage or nested module had nothing in their favour, and the root package needs only one import path and one doterr.go.
- **Revoke through the broker's client (Q2 C):** `Minter.Revoke` received no HTTP client, so a minter could only revoke through `http.DefaultTransport`, which fails on a GitHub Enterprise Server behind a private CA or proxy after a mint through the broker's client succeeded. Mike chose to change go-secrets' interface (E-2814) over a second client setting on the minter or a per-credential map, since go-secrets is unpublished and nothing else implements `Minter`.
- **Require go-secrets by a tag (Q3 B):** go-ghutil requires go-secrets v0.1.0, released by E-2815 after E-2814 lands, rather than a pseudo-version. This task is blocked by E-2815.

## Decided without asking (listed to Mike, not objected to)

- `params` holds exactly one of `client_id` (the `iss` GitHub recommends) or `app_id`. GitHub accepts either, and they are different values.
- The JWT is built by hand (header, claims, base64url, `Signer.Sign`) rather than with a JWT library, because the signer is go-secrets' and only RS256 is needed. `iat` is now−60s as GitHub's docs recommend. `exp` is now+5min, well under GitHub's 10-minute cap and long enough for one Mint's 1+N requests.
- The installation is looked up on every Mint, not cached or configured. One extra request per command costs less than a stale installation ID after an App is reinstalled.
- Permissions are mapped through `InstallationPermissions`' JSON tags, so the set of known names follows go-github's version without a hand-kept list.
- Narrowing is verified from the echoed `permissions` and `repositories`, and a wider token is revoked and refused. GitHub widens silently when filters are empty, and Enterprise-account installations can't be narrowed. `metadata: read` is tolerated because GitHub may add it to every installation token.
- Errors never carry a response body or go-github's message, on all three calls. The brief forbids token-exchange bodies, and one uniform rule is simpler to check. Status plus `X-GitHub-Request-Id` is enough to look a failure up.
- Ready-made capabilities are functions, so no caller can change a shared permission map.
- The base URL is used as given (`WithURLs`, no `api/v3/` added), so a GitHub Enterprise Server profile names its full API root.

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
