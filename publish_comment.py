#!/usr/bin/env python3
"""Post review.md as a PR comment (updated in place) or a commit comment."""
import json
import os
import urllib.request
from pathlib import Path

MARKER = "<!-- ai-security-review -->"


def api(method, url, payload=None):
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8") if payload else None,
        headers={
            "Authorization": f"Bearer {os.environ['GH_TOKEN']}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json",
        },
        method=method,
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def main():
    repo = f"https://api.github.com/repos/{os.environ['GITHUB_REPOSITORY']}"
    number = os.environ.get("PR_NUMBER")
    report = Path("review.md").read_text(encoding="utf-8")
    if not report.strip():
        raise SystemExit("Review report is empty")
    body = f"{MARKER}\nAutomated AI-assisted static security review.\n\n{report}"
    if len(body) > 60000:
        body = body[:59900] + "\n\n[Report truncated.]"

    if not number:
        api("POST", f"{repo}/commits/{os.environ['COMMIT_SHA']}/comments",
            {"body": body})
        return
    for comment in api("GET", f"{repo}/issues/{number}/comments?per_page=100"):
        if (comment["user"]["login"] == "github-actions[bot]"
                and comment["body"].startswith(MARKER)):
            api("PATCH", f"{repo}/issues/comments/{comment['id']}", {"body": body})
            return
    api("POST", f"{repo}/issues/{number}/comments", {"body": body})


if __name__ == "__main__":
    main()
