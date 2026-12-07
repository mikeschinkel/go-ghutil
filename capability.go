package ghutil

import (
	"github.com/mikeschinkel/go-secrets"
)

// Trigger returns the capability to dispatch a workflow: actions: write. Each
// call returns a fresh value, so no caller can change another's permissions.
func Trigger() secrets.Capability {
	return secrets.Capability{
		Name:        "trigger",
		Permissions: map[string]string{"actions": "write"},
	}
}

// Watch returns the capability to follow workflow runs and jobs: actions:
// read. Each call returns a fresh value.
func Watch() secrets.Capability {
	return secrets.Capability{
		Name:        "watch",
		Permissions: map[string]string{"actions": "read"},
	}
}
