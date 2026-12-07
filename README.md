# go-ghutil

Go helpers built on top of [google/go-github](https://github.com/google/go-github):
they make calling it simpler and cover use cases it doesn't.

```go
import "github.com/mikeschinkel/go-ghutil"
```

## GitHub App minter

`ghutil.AppMinter` lets [go-secrets](https://github.com/mikeschinkel/go-secrets)'
broker mint GitHub App installation tokens and revoke them, without a token
ever leaving the process. Register it with the broker:

```go
broker, err := secrets.NewBroker(secrets.BrokerArgs{
	Profiles:   profiles, // parsed by the application
	Minters:    []secrets.Minter{ghutil.NewAppMinter()},
	HTTPClient: httpClient,
})

lease, err := broker.Mint(ctx, secrets.MintArgs{
	Provider:     ghutil.Provider,
	Repo:         "owner/repo",
	Capabilities: []secrets.Capability{ghutil.Trigger(), ghutil.Watch()},
})
defer lease.Release(ctx)

cred, err := lease.Credential("trigger")
client := &http.Client{Transport: cred.Transport(nil)}
```

For each mint, the minter signs one App JWT through the profile's signer
(ssh-agent or a PEM key), so one presence prompt covers the whole operation.
It finds the repo's installation, asks for one installation token per
capability, and then drops the JWT. `Release` revokes every token through the
broker's HTTP client.

### Profile params

A GitHub profile's `params` names the App, with exactly one of these keys:

```json
{ "client_id": "Iv23liExample" }
```

```json
{ "app_id": 123456 }
```

GitHub recommends the client ID. The broker refuses a profile with neither key,
with both, or with any other key.

### Capabilities

A capability is a name and the GitHub permissions it needs, using the
permission names of GitHub's installation-token API. Two are ready-made:

| Function           | Name      | Permissions       |
|--------------------|-----------|-------------------|
| `ghutil.Trigger()` | `trigger` | `actions: write`  |
| `ghutil.Watch()`   | `watch`   | `actions: read`   |

You can define your own as `secrets.Capability{Name, Permissions}`. A
permission name GitHub doesn't define is refused before anything is signed or
sent.

### Narrowing, and checking it

Each token is requested for the one repo the operation targets and only the
capability's permissions. GitHub echoes what it granted. The minter revokes and
refuses (`ErrTokenTooWide`) a token that came back wider than requested:
- a permission that wasn't asked for (apart from `metadata: read`, which GitHub
  may add to any token);
- a higher level than asked for;
- any repository list other than exactly the target repo.

### GitHub Enterprise Server

Set the profile's `base_url`, and pass the same URL as `MintArgs.BaseURL`, to
the server's full API root, such as `https://ghe.example.com/api/v3`. The
minter uses the URL exactly as given and adds no `api/v3/` of its own. The App
JWT is sent only to that host.

### Errors

The minter's errors wrap `ghutil.ErrAppMinter` along with a step sentinel
(`ErrInstallationLookup`, `ErrTokenExchange`, `ErrRevoke`) and a category such
as `ErrAppNotInstalled` (404), `ErrPermissionDenied` (422) or
`ErrUnexpectedStatus`. They carry the endpoint, the HTTP status and GitHub's
`X-GitHub-Request-Id`. They never contain a response body, a JWT or a token.
