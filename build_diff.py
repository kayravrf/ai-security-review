#!/usr/bin/env python3
"""Write the lines a PR added, blanking those reported by the Gitleaks Action."""
import json
import re
import subprocess
import sys
from pathlib import Path

# Paths Gitleaks does not scan (allowlists) are never sent to the AI.
UNSCANNED = re.compile(
    r"(^|/)(tests|node_modules|vendor|dist|build)/|(^|/)\.gitleaks"
    r"|(\.lock|-lock\.json|-lock\.yaml|go\.sum|go\.mod|\.min\.js|\.min\.css|\.map"
    r"|\.svg|\.pdf|\.png|\.jpe?g|\.gif|\.zip)$"
)


def git(*args):
    out = subprocess.run(["git", "-c", "core.quotepath=off", *args],
                         capture_output=True, check=True).stdout
    return out.decode("utf-8", errors="replace")


def build(base, head, report):
    commits = set(git("rev-list", "--no-merges", "--first-parent",
                      f"{base}..{head}").split())
    # The Action reads only the first 30 commits of a PR.
    if len(git("rev-list", f"{base}..{head}").split()) > 30:
        raise RuntimeError("PR has more than 30 commits; scan would be incomplete")

    found = set()
    for result in json.loads(Path(report).read_text())["runs"][0]["results"]:
        sha = result["partialFingerprints"]["commitSha"]
        place = result["locations"][0]["physicalLocation"]
        path = place["artifactLocation"]["uri"]
        region = place["region"]
        for line in range(region["startLine"], region["endLine"] + 1):
            found.add((sha, path, line))

    output = []
    stats = git("diff", "--numstat", "--no-renames", "--diff-filter=AM",
                f"{base}...{head}")
    for row in stats.splitlines():
        added, _, path = row.split("\t", 2)
        if added in ("-", "0") or UNSCANNED.search(path):
            continue
        sha = origin = line = number = None
        for text in git("blame", "--porcelain", head, "--", path).split("\n"):
            header = re.match(r"^([0-9a-f]{40}) (\d+) (\d+)", text)
            if header:
                sha, line, number = header[1], int(header[2]), header[3]
            elif text.startswith("filename "):
                origin = text[9:]
            elif text.startswith("\t") and sha in commits:
                hidden = (sha, origin, line) in found or "gitleaks:allow" in text
                output.append(f"{path}:{number}: {'' if hidden else text[1:]}")
    return "\n".join(output) + "\n" if output else ""


if __name__ == "__main__":
    base, head, report, target = sys.argv[1:5]
    Path(target).write_text(build(base, head, report), encoding="utf-8")
