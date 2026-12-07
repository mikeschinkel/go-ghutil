// Package ghutil holds helpers built on top of google/go-github.
//
// AppMinter is a GitHub App minter for github.com/mikeschinkel/go-secrets'
// broker. Register it with secrets.NewBroker, and the broker mints GitHub App
// installation tokens, one per capability, each narrowed to the one repo an
// operation targets, and revokes them when the lease is released. No API in
// this package returns a token or the App JWT, and no error carries one or a
// GitHub response body.
package ghutil
