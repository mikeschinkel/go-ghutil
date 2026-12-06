# E-2734 plan: the GitHub App minter in go-ghutil

## Shape

The minter goes in the root package `ghutil` of `github.com/mikeschinkel/go-ghutil`. It imports `github.com/mikeschinkel/go-secrets` and implements `secrets.Minter`, as a `database/sql` driver implements `database/sql/driver`. Its three GitHub calls go through `github.com/google/go-github/v93/github`. The `go.mod` requires go-secrets by the `v0.1.0` tag that E-2815 releases (after E-2814 changes `Minter.Revoke` to receive the broker's HTTP client). While that tag doesn't exist, local development uses the per-worktree `go.work`, and the module isn't landed until the tag exists.

## Files and types

- `minter.go`: `AppMinter` with `NewAppMinter() *AppMinter`. `Provider()` returns `"github"`. `DefaultBaseURL()` returns `https://api.github.com/`. `ValidateProfile(p)` decodes `p.Params` as `AppParams{ClientID string \`json:"client_id"\`; AppID int64 \`json:"app_id"\`}`, refusing unknown keys and requiring exactly one of the two.
- `jwt.go`: `appJWT(ctx, signer, issuer, now) (string, error)` builds the compact JWT by hand: header `{"alg":"RS256","typ":"JWT"}`, claims `iat` = now−60s, `exp` = now+5min and `iss` = the client ID or the decimal app ID. Both are base64url without padding, and it signs through `signer.Sign(ctx, secrets.RS256, signingInput)`. No JWT library.
- `transport.go`: `bearerTransport{token, baseURL, base}` adds `Authorization: Bearer <jwt>` to a clone of each request whose scheme and host match the base URL. It refuses any other host, and it puts the caller's request back on the response. It's used only for the JWT. Installation tokens travel through `secrets.Credential.Transport`.
- `mint.go`: `AppMinter.Mint(ctx, req)`:
  1. Decode params. Map each capability's permissions onto `github.InstallationPermissions` by JSON-marshalling the map and decoding it with unknown fields refused, so an unknown permission name is refused before any request goes out.
  2. Sign one JWT. Build a go-github client with `WithHTTPClient` (a shallow copy of `req.HTTPClient` whose Transport is the bearer transport wrapped around the original) and `WithURLs(req.BaseURL)`.
  3. Call `Apps.GetRepositoryInstallation(owner, repo)`.
  4. For each capability, call `Apps.CreateInstallationToken(id, {Repositories: [repo name], Permissions: mapped})`. Then check the echoed narrowing. Any permission not asked for (other than `metadata: read`), any level higher than asked, or any repository list other than exactly the target repo makes the minter revoke that token and refuse it with `ErrTokenTooWide`. A good token becomes `secrets.NewCredential({Token, Scheme: "Bearer", BaseURL, Capability, Repo, ExpiresAt: expires_at, Minted: true})`.
  5. On a failure partway, return the credentials already minted along with the error, so the broker revokes them. The JWT and client are dropped when `Mint` returns.
- `revoke.go`: `AppMinter.Revoke` builds a go-github client over the broker's HTTP client (as E-2814 passes it) with its Transport wrapped by `cred.Transport`, and calls `Apps.RevokeInstallationToken`. Any status other than 204 is an error.
- `errors.go`: sentinels `ErrInvalidParams`, `ErrUnknownPermission`, `ErrAppNotInstalled` (404 on the installation lookup), `ErrPermissionDenied` (422 on the token exchange), `ErrTokenExchange`, `ErrTokenTooWide`, `ErrRevoke`. `githubErr` turns a go-github error into a doterr error carrying the endpoint, the HTTP status and `X-GitHub-Request-Id`, never the response body or go-github's message.
- `capability.go`: `Trigger()` returns `secrets.Capability{Name: "trigger", Permissions: {"actions": "write"}}` and `Watch()` returns `{Name: "watch", Permissions: {"actions": "read"}}`. Each call returns a fresh map.
- `doterr.go`: drop-in copy synced from go-doterr, `package ghutil`.

## Tests

A `test/` module (own `go.mod`, `replace ../`) per ED-1650. A fake GitHub on `httptest` serves the endpoints `GET repos/{o}/{r}/installation`, `POST app/installations/{id}/access_tokens` and `DELETE installation/token`. It verifies each JWT's RS256 signature with the test key's public half and checks its claims. It records request bodies and the Authorization header on each call, and can be scripted to return 404, 422, 500, wider permissions, extra repositories, or a failed revoke. The tests sign with a test `secrets.Signer` over an RSA key generated in the test. They cover params validation, unknown permissions, one JWT per Mint, per-capability narrowing in the request, wider-token refusal with revoke, partial failure returning the minted credentials, revoke auth and status handling, body-free errors, the base URL used as given (an Enterprise-style path), the ready-made capabilities, and an end-to-end mint and release through `secrets.NewBroker` with the minter registered. No test touches the network.

## Repo baseline

If E-2732 hasn't already set it up: `go.mod` at `go 1.27.0`; a `justfile` (test, lint, build with `CGO_ENABLED=0`); `.github/workflows/test.yml` on Go 1.27 with `GOWORK=off`, golangci-lint v2.15.0 or later and `-race`; the Release workflow Endless generates, whose commit-list `git log` ends with `':(exclude).endless'`; `/bin/` and Endless's per-checkout files in `.gitignore`; `AGENTS.md` with the repo's rules, imported from `CLAUDE.md` by an `@AGENTS.md` line. The README gains a section on the minter: profile params, the ready-made capabilities, GitHub Enterprise Server base URLs, and narrowing verification.
