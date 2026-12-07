package ghutil

import (
	"net/http"

	"github.com/google/go-github/v93/github"
)

// requestIDHeader is the header GitHub uses to identify a request in its logs.
const requestIDHeader = "X-GitHub-Request-Id"

// githubErr turns a go-github failure into an error for step. When GitHub
// answered, the error carries the endpoint, the status and GitHub's request
// ID, and never the response body or go-github's message, which quotes it.
// When no answer came, it carries the cause, which go-github has already
// stripped of query secrets. notFound and unprocessable name the category for
// a 404 or a 422; nil means ErrUnexpectedStatus.
func githubErr(step error, endpoint string, resp *github.Response, cause error, notFound, unprocessable error) (err error) {
	var status int
	var category error

	if resp == nil || resp.Response == nil || resp.StatusCode < http.StatusMultipleChoices {
		err = NewErr(ErrRequestFailed, "endpoint", endpoint, cause)
		goto end
	}
	status = resp.StatusCode
	category = ErrUnexpectedStatus
	switch {
	case status == http.StatusNotFound && notFound != nil:
		category = notFound
	case status == http.StatusUnprocessableEntity && unprocessable != nil:
		category = unprocessable
	}
	err = NewErr(category,
		"endpoint", endpoint,
		"status", status,
		"request_id", resp.Header.Get(requestIDHeader),
	)

end:
	return WithErr(err, step)
}
