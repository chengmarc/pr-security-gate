"""GitLab adapter: interface mapped, not implemented.

Only this file changes to run the gate on GitLab; the decision logic, scanners and
AI pass are platform-free. How each piece maps:

| Gate needs             | GitHub (implemented)                         | GitLab                                                              |
|------------------------|----------------------------------------------|---------------------------------------------------------------------|
| PR identity, SHAs      | `pull_request_target` event payload          | merge request pipeline vars: `CI_MERGE_REQUEST_IID`, `CI_MERGE_REQUEST_DIFF_BASE_SHA`, `CI_COMMIT_SHA` |
| Diff                   | `GET /pulls/:n` with `Accept: ...diff`       | `GET /projects/:id/merge_requests/:iid/diffs`                       |
| Who added a label      | `GET /issues/:n/events`                      | `GET /projects/:id/merge_requests/:iid/resource_label_events`       |
| Remove label           | `DELETE /issues/:n/labels/:name`             | `PUT /projects/:id/merge_requests/:iid` with `remove_labels`        |
| Sticky comment         | issue comments API                           | merge request notes API                                             |
| Required check         | branch protection: required status check    | job in the MR pipeline + "Pipelines must succeed"                   |
| Run gate code from the target branch, not the MR | `pull_request_target` + checkout of base | a protected pipeline config from the target branch (e.g. pipeline execution policy or `include:` from a protected project) |
"""

from .base import LabelEvent, PullRequest


class GitLabPlatform:
    def __init__(self, *_, **__):
        raise NotImplementedError("GitLab adapter is mapped in this module's docstring, not implemented")

    def pull_request(self) -> PullRequest: ...
    def diff(self, pr: PullRequest) -> str: ...
    def label_events(self, pr: PullRequest) -> list[LabelEvent]: ...
    def remove_label(self, pr: PullRequest, label: str) -> None: ...
    def upsert_comment(self, pr: PullRequest, marker: str, body: str) -> None: ...
    def write_summary(self, body: str) -> None: ...
