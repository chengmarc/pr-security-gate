import json
import os
import urllib.parse
import urllib.request

from .base import LabelEvent, PullRequest

_API = "https://api.github.com"


class GitHubPlatform:
    def __init__(self, repo: str, token: str, event: dict, summary_path: str | None):
        self.repo = repo
        self.token = token
        self.event = event
        self.summary_path = summary_path

    @classmethod
    def from_env(cls) -> "GitHubPlatform":
        with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as f:
            event = json.load(f)
        return cls(os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_TOKEN"], event,
                   os.environ.get("GITHUB_STEP_SUMMARY"))

    def _request(self, method: str, path: str, body: dict | None = None,
                 accept: str = "application/vnd.github+json") -> bytes:
        req = urllib.request.Request(
            _API + path, method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers={"Authorization": f"Bearer {self.token}", "Accept": accept,
                     "X-GitHub-Api-Version": "2022-11-28"},
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.read()

    def _json(self, method: str, path: str, body: dict | None = None):
        raw = self._request(method, path, body)
        return json.loads(raw) if raw else None

    def pull_request(self) -> PullRequest:
        pr = self.event["pull_request"]
        return PullRequest(
            number=pr["number"], title=pr["title"], base_sha=pr["base"]["sha"],
            head_sha=pr["head"]["sha"], event_action=self.event.get("action", ""),
            labels=[l["name"] for l in pr.get("labels", [])], url=pr["html_url"],
        )

    def diff(self, pr: PullRequest) -> str:
        return self._request("GET", f"/repos/{self.repo}/pulls/{pr.number}",
                             accept="application/vnd.github.diff").decode("utf-8", "replace")

    def label_events(self, pr: PullRequest) -> list[LabelEvent]:
        events = self._json("GET", f"/repos/{self.repo}/issues/{pr.number}/events?per_page=100") or []
        return [LabelEvent(e["event"], e["label"]["name"], (e.get("actor") or {}).get("login", ""),
                           e["created_at"])
                for e in events if e.get("event") in ("labeled", "unlabeled")]

    def remove_label(self, pr: PullRequest, label: str) -> None:
        self._request("DELETE", f"/repos/{self.repo}/issues/{pr.number}/labels/"
                      + urllib.parse.quote(label))

    def upsert_comment(self, pr: PullRequest, marker: str, body: str) -> None:
        comments = self._json("GET", f"/repos/{self.repo}/issues/{pr.number}/comments?per_page=100") or []
        mine = next((c for c in comments if marker in (c.get("body") or "")), None)
        text = f"{marker}\n{body}"
        if mine:
            self._json("PATCH", f"/repos/{self.repo}/issues/comments/{mine['id']}", {"body": text})
        else:
            self._json("POST", f"/repos/{self.repo}/issues/{pr.number}/comments", {"body": text})

    def write_summary(self, body: str) -> None:
        if self.summary_path:
            with open(self.summary_path, "a", encoding="utf-8") as f:
                f.write(body + "\n")
