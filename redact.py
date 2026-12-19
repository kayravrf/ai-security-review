import json
import shutil
import subprocess
import tempfile
from pathlib import Path


CONFIG = Path(__file__).resolve().parent / ".gitleaks.toml"


def gitleaks_redact(text: str) -> tuple[str, dict[str, int]]:
    """Detect and redact secrets using Gitleaks findings."""

    if not isinstance(text, str):
        raise TypeError("Input must be a string")

    executable = shutil.which("gitleaks")
    if not executable:
        raise RuntimeError("Gitleaks is not installed or not in PATH")

    if not CONFIG.is_file():
        raise RuntimeError(f"Gitleaks config is missing: {CONFIG}")

    counts = {}

    with tempfile.TemporaryDirectory(prefix="ai-review-") as temp:
        root = Path(temp)
        scan_dir = root / "scan"
        scan_dir.mkdir()

        source = scan_dir / "input.txt"
        report = root / "report.json"

        source.write_text(text, encoding="utf-8")

        command = [
            executable,
            "dir",
            "--config", str(CONFIG),
            "--report-format", "json",
            "--report-path", str(report),
            "--no-banner",
            str(scan_dir),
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

        if not report.is_file():
            raise RuntimeError("Gitleaks did not create its JSON report")

        try:
            findings = json.loads(report.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise RuntimeError("Invalid Gitleaks report") from exc

        if not isinstance(findings, list):
            raise RuntimeError("Unexpected Gitleaks report format")

        secrets = {}

        for finding in findings:
            if not isinstance(finding, dict):
                raise RuntimeError("Invalid Gitleaks finding")

            secret = finding.get("Secret")
            rule = str(finding.get("RuleID") or "UNKNOWN")

            if not isinstance(secret, str) or not secret:
                raise RuntimeError("Invalid secret in Gitleaks report")

            if secret not in text:
                raise RuntimeError(
                    "Gitleaks reported a secret not present in input"
                )

            secrets.setdefault(secret, rule)

        safe_text = text

        for secret in sorted(secrets, key=len, reverse=True):
            rule = secrets[secret]
            marker = f"[REDACTED:{rule}]"

            occurrences = safe_text.count(secret)

            if occurrences:
                safe_text = safe_text.replace(secret, marker)
                counts[rule] = counts.get(rule, 0) + occurrences

        return safe_text, counts


def redact(text: str) -> tuple[str, dict[str, int]]:
    return gitleaks_redact(text)
