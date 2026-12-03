Objective: start go-ghutil, a Go module of helpers built on top of google/go-github that streamline calling it and cover use cases it does not. Mike's words: "functionality ON TOP OF google/go-github that streamlines calling google/go-github and/or that addresses use-cases google/go-github does not."

First callers: gomion's release package (E-2347), which endless-go's `project release` calls (E-2689, ED-1688). They need, first, dispatching a workflow and following the run it creates through the Actions runs and jobs endpoints (poll with backoff, never the Checks API, which fine-grained PATs cannot read). The create-a-workflow-dispatch-event endpoint now returns the run it created (`workflow_run_id`, `run_url`, `html_url`); follow that ID, and identify the run by workflow, event, head commit and creation time only when a server omits it. Later helpers the same callers need: whether a tag exists on the remote (for resuming), and re-marking a module's most recent release as Latest.

Constraints already set:
- Callers pass their own http.Client; go-ghutil never obtains, stores or prints a credential, and never imports go-secrets. The token stays in the caller's process: no shelling out to `gh`.
- Where go-github lags a field GitHub returns (such as `workflow_run_id`), go-ghutil reads it from the raw response.
- cgo-free. go-doterr is a drop-in copy, never a module dependency.
- Tests fake GitHub over HTTP and never touch the network.
