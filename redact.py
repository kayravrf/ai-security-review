

import json
import shutil
import subprocess
import tempfile
from pathlib import Path


def gitleaks_redact(text: str) -> tuple[str, dict[str, int]]:
    """Detect and redact Gitleaks findings using reported line/column ranges."""

    executable = shutil.which("gitleaks")
    if not executable:
        raise RuntimeError("Gitleaks is not installed or not in PATH")

    if not isinstance(text, str):
        raise TypeError("Input must be a string")

    counts = {}

    with tempfile.TemporaryDirectory(prefix="ai-review-") as temp:
        root = Path(temp)
        source = root / "input.txt"
        report = Path(tempfile.gettempdir()) / (
            f"gitleaks-report-{next(tempfile._get_candidate_names())}.json"
        )

        try:
            source.write_text(text, encoding="utf-8")

            command = [
                executable,
                "dir",
                "--report-format", "json",
                "--report-path", str(report),
                "--redact",
                "--no-banner",
                str(root),
            ]

            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )

            if result.returncode not in (0, 1):
                raise RuntimeError(
                    f"Gitleaks failed: {result.stderr[:500]}"
                )

            if not report.exists():
                raise RuntimeError("Gitleaks did not create its JSON report")

            findings = json.loads(report.read_text(encoding="utf-8"))

            if not isinstance(findings, list):
                raise RuntimeError("Unexpected Gitleaks report format")

            lines = text.splitlines(keepends=True)
            replacements = []

            for finding in findings:
                start_line = int(finding["StartLine"])
                end_line = int(finding["EndLine"])
                start_col = int(finding["StartColumn"])
                end_col = int(finding["EndColumn"])
                rule = str(finding.get("RuleID") or "UNKNOWN")

                if not (
                    1 <= start_line <= end_line <= len(lines)
                    and start_col >= 1
                    and end_col >= start_col
                ):
                    raise RuntimeError("Invalid Gitleaks finding positions")

                replacements.append((
                    start_line - 1,
                    end_line - 1,
                    start_col - 1,
                    end_col,
                    rule,
                ))

            for first, last, start_col, end_col, rule in sorted(
                replacements, reverse=True
            ):
                marker = f"[REDACTED:{rule}]"

                if first == last:
                    line = lines[first]
                    content_end = len(line.rstrip("\r\n"))

                    if not (start_col < end_col <= content_end):
                        raise RuntimeError("Invalid secret column range")

                    lines[first] = (
                        line[:start_col] + marker + line[end_col:]
                    )

                else:
                    first_line = lines[first]
                    last_line = lines[last]

                    if start_col > len(first_line.rstrip("\r\n")):
                        raise RuntimeError("Invalid multiline start")

                    if end_col > len(last_line.rstrip("\r\n")):
                        raise RuntimeError("Invalid multiline end")

                    prefix = first_line[:start_col]
                    suffix = last_line[end_col:]

                    lines[first:last + 1] = [
                        prefix + marker + suffix
                    ]

                counts[rule] = counts.get(rule, 0) + 1

            return "".join(lines), counts

        except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            raise RuntimeError("Invalid Gitleaks report data") from exc

        finally:
            report.unlink(missing_ok=True)


def redact(text: str) -> tuple[str, dict[str, int]]:
    return gitleaks_redact(text)
