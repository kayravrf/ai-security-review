

#!/usr/bin/env python3
"""Fetch PR diffs and publish review comments using GitHub API."""

import argparse
import os
import re
import sys
from pathlib import Path

import requests

from redact import redact

API_BASE = "https://api.github.com"
MAX_DIFF_SIZE = 1_500_000
MAX_COMMENT_SIZE = 60_000


def get_config():
    token = os.environ.get("GH_TOKEN", "").strip()
    repository = os.environ.get("GITHUB_REPOSITORY", "").strip()
    pr_number = os.environ.get("PR_NUMBER", "").strip()

    if not token:
        raise RuntimeError("GH_TOKEN is missing")

    if not re.fullmatch(
        r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",
        repository,
    ):
        raise RuntimeError("Invalid GITHUB_REPOSITORY")

    if not pr_number.isdigit():
        raise RuntimeError("Invalid PR_NUMBER")

    return token, repository, pr_number


def github_request(method, url, token, **kwargs):
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }

    custom_headers = kwargs.pop("headers", {})
    headers.update(custom_headers)

    response = requests.request(
        method,
        url,
        headers=headers,
        timeout=(10, 60),
        **kwargs,
    )

    response.raise_for_status()
    return response


def fetch_diff(output_path):
    token, repository, pr_number = get_config()

    url = (
        f"{API_BASE}/repos/{repository}"
        f"/pulls/{pr_number}"
    )

    response = github_request(
        "GET",
        url,
        token,
        headers={
            "Accept": "application/vnd.github.diff",
        },
    )

    diff = response.content.decode(
        "utf-8",
        errors="replace",
    )

    if not diff.strip():
        raise RuntimeError("PR diff is empty")

    if len(diff.encode("utf-8")) > MAX_DIFF_SIZE:
        raise RuntimeError("PR diff exceeds size limit")

    # Redact secrets before storing or transferring the diff.
    safe_diff, secret_counts = redact(diff)

    Path(output_path).write_text(
        safe_diff,
        encoding="utf-8",
    )

    total = sum(secret_counts.values())

    print(
        f"PR diff saved. Redacted secrets: {total}"
    )


def publish_comment(input_path):
    token, repository, pr_number = get_config()

    report = Path(input_path).read_text(
        encoding="utf-8",
        errors="replace",
    )

    if not report.strip():
        raise RuntimeError("Review report is empty")

    body = (
        "<!-- ai-security-review -->\n"
        "Automated AI-assisted static security review.\n\n"
        + report
    )

    if len(body) > MAX_COMMENT_SIZE:
        body = body[:MAX_COMMENT_SIZE - 100]
        body += "\n\n[Report truncated.]"

    url = (
        f"{API_BASE}/repos/{repository}"
        f"/issues/{pr_number}/comments"
    )

    github_request(
        "POST",
        url,
        token,
        json={"body": body},
    )

    print(
        f"Review comment published for PR #{pr_number}"
    )


def main():
    parser = argparse.ArgumentParser(
        description="GitHub PR security review integration"
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True,
    )

    fetch_parser = subparsers.add_parser(
        "fetch",
        help="Fetch and redact a PR diff",
    )

    fetch_parser.add_argument(
        "--output",
        required=True,
    )

    comment_parser = subparsers.add_parser(
        "comment",
        help="Publish the AI review report",
    )

    comment_parser.add_argument(
        "--input",
        required=True,
    )

    args = parser.parse_args()

    if args.command == "fetch":
        fetch_diff(args.output)

    elif args.command == "comment":
        publish_comment(args.input)


if __name__ == "__main__":
    try:
        main()

    except Exception as exc:
        print(
            f"ERROR: {exc}",
            file=sys.stderr,
        )
        sys.exit(1)
