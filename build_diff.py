#!/usr/bin/env python3
"""Write the lines a PR added, blanking those reported by the BetterLeaks Action."""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

# Paths Gitleaks does not scan (allowlists) are never sent to the AI.
UNSCANNED = re.compile(
    r"(^|/)(tests|node_modules|vendor|dist|build)/|(^|/)\.(git|better)leaks"
    r"|(^|/)(\.env[^/]*|id_rsa|id_ed25519)$|\.(pem|key|p12|pfx|tfstate)$"
    r"|(\.lock|-lock\.json|-lock\.yaml|go\.sum|go\.mod|\.min\.js|\.min\.css|\.map"
    r"|\.svg|\.pdf|\.png|\.jpe?g|\.gif|\.zip)$"
)


def git(*args):
    out = subprocess.run(["git", "-c", "core.quotepath=off", *args],
                         capture_output=True, check=True).stdout
    return out.decode("utf-8", errors="replace")


def findings(report):
    found = set()
    for result in json.loads(Path(report).read_text())["runs"][0]["results"]:
        for location in result["locations"]:
            place = location["physicalLocation"]
            path = place["artifactLocation"]["uri"].removeprefix("./")
            region = place["region"]
            end = region.get("endLine", region["startLine"])
            for line in range(region["startLine"], end + 1):
                found.add((path, line))
    return found


def redact_line(found, path, number, text):
    hidden = (path, number) in found
    return f"{path}:{number}: {'' if hidden else text}"


def build_full(report, prefixes=()):
    """Every tracked text file of the checked-out branch."""
    found = findings(report)
    output = []
    for path in filter(None, git("ls-files", "-z").split("\0")):
        file = Path(path)
        if prefixes and not path.startswith(tuple(prefixes)):
            continue
        if UNSCANNED.search(path) or file.is_symlink() or not file.is_file():
            continue
        data = file.read_bytes()
        if b"\0" in data:
            continue
        lines = data.decode("utf-8", errors="replace").split("\n")
        if lines and not lines[-1]:
            lines.pop()
        output += [redact_line(found, path, n, t) for n, t in enumerate(lines, 1)]
    return "\n".join(output) + "\n" if output else ""


def build(base, head, report):
    for revision in (base, head):
        if not re.fullmatch(r"[0-9a-f]{40}", revision):
            raise ValueError("base and head must be full commit SHAs")
    commits = set(git("rev-list", f"{base}..{head}").split())
    found = findings(report)

    output = []
    stats = git("diff", "--numstat", "-z", "--no-renames", "--diff-filter=AM",
                f"{base}...{head}")
    for row in filter(None, stats.split("\0")):
        added, _, path = row.split("\t", 2)
        if added in ("-", "0") or UNSCANNED.search(path):
            continue
        sha = number = None
        for text in git("blame", "--porcelain", head, "--", path).split("\n"):
            header = re.match(r"^([0-9a-f]{40}) (\d+) (\d+)", text)
            if header:
                sha, number = header[1], int(header[3])
            elif text.startswith("\t") and sha in commits:
                output.append(redact_line(found, path, number, text[1:]))
    return "\n".join(output) + "\n" if output else ""


if __name__ == "__main__":
    if sys.argv[1] == "--full":
        report, target = sys.argv[2:4]
        text = build_full(report, os.environ.get("REVIEW_PATHS", "").split())
    else:
        base, head, report, target = sys.argv[1:5]
        text = build(base, head, report)
    Path(target).write_text(text, encoding="utf-8")
