package ghutil

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/google/go-github/v93/github"
)

// permissionRank orders GitHub's permission levels; a level it does not list
// is treated as wider than any requested one.
var permissionRank = map[string]int{
	"read":  1,
	"write": 2,
	"admin": 3,
}

// implicitPermission is the one permission GitHub may add to every
// installation token without being asked.
const (
	implicitPermission = "metadata"
	implicitLevel      = "read"
)

// installationPermissions maps a capability's permissions onto go-github's
// struct through its JSON tags, refusing a name the struct does not define, so
// the set of known names follows go-github's version.
func installationPermissions(perms map[string]string) (out *github.InstallationPermissions, err error) {
	var data []byte
	var dec *json.Decoder

	data, err = json.Marshal(perms)
	if err != nil {
		err = NewErr(ErrUnknownPermission, err)
		goto end
	}
	out = &github.InstallationPermissions{}
	dec = json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	err = dec.Decode(out)
	if err != nil {
		out = nil
		err = NewErr(ErrUnknownPermission, err)
		goto end
	}

end:
	return out, err
}

// permissionMap turns go-github's struct back into name → level.
func permissionMap(perms *github.InstallationPermissions) (out map[string]string, err error) {
	var data []byte

	data, err = json.Marshal(perms)
	if err != nil {
		err = NewErr(ErrInvalidResponse, err)
		goto end
	}
	err = json.Unmarshal(data, &out)
	if err != nil {
		err = NewErr(ErrInvalidResponse, err)
		goto end
	}

end:
	return out, err
}

// checkNarrowed refuses a token whose echoed permissions or repositories are
// wider than requested: a permission not asked for (apart from metadata:
// read), a level above the one asked for, or any repository list other than
// exactly the target repo.
func checkNarrowed(tok *github.InstallationToken, requested map[string]string, repo string) (err error) {
	var granted map[string]string
	var name, level, asked string
	var ok bool
	var r *github.Repository

	if tok.Permissions == nil {
		err = NewErr(ErrTokenTooWide, "reason", "permissions not echoed")
		goto end
	}
	granted, err = permissionMap(tok.Permissions)
	if err != nil {
		goto end
	}
	for name, level = range granted {
		asked, ok = requested[name]
		if !ok {
			if name == implicitPermission && level == implicitLevel {
				continue
			}
			err = NewErr(ErrTokenTooWide, "permission", name, "granted", level)
			goto end
		}
		if permissionRank[level] == 0 || permissionRank[level] > permissionRank[asked] {
			err = NewErr(ErrTokenTooWide, "permission", name, "granted", level, "requested", asked)
			goto end
		}
	}
	if len(tok.Repositories) != 1 {
		err = NewErr(ErrTokenTooWide, "reason", "repositories", "count", len(tok.Repositories))
		goto end
	}
	r = tok.Repositories[0]
	if r == nil || !strings.EqualFold(r.GetFullName(), repo) {
		err = NewErr(ErrTokenTooWide, "reason", "repository", "granted", r.GetFullName(), "requested", repo)
		goto end
	}

end:
	return err
}
