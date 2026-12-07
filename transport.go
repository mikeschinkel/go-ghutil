package ghutil

import (
	"net/http"
	"net/url"
	"strings"
)

// bearerTransport adds the App JWT to requests bound for the API host. It
// sets Authorization only on a clone, so the caller's request never carries
// the JWT, refuses any other host, and puts the caller's request back on the
// response.
type bearerTransport struct {
	token   string
	baseURL *url.URL
	base    http.RoundTripper
}

func (t *bearerTransport) RoundTrip(req *http.Request) (resp *http.Response, err error) {
	var clone *http.Request
	var base http.RoundTripper

	if req.URL == nil ||
		!strings.EqualFold(req.URL.Scheme, t.baseURL.Scheme) ||
		!strings.EqualFold(req.URL.Host, t.baseURL.Host) {
		err = NewErr(ErrHostNotAllowed, "allowed_host", t.baseURL.Host)
		if req.URL != nil {
			err = WithErr(err, "host", req.URL.Host)
		}
		goto end
	}
	base = t.base
	if base == nil {
		base = http.DefaultTransport
	}
	clone = req.Clone(req.Context())
	clone.Header.Set("Authorization", "Bearer "+t.token)
	resp, err = base.RoundTrip(clone)
	if resp != nil {
		resp.Request = req
	}

end:
	return resp, err
}
