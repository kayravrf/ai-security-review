# AI Security Review Pipeline – maintenance notes

## Security and workflow updates
- Replace the manual Gitleaks release download, checksum, and extraction commands with the Marketplace action `gacts/gitleaks@v1`.
- Pin the Gitleaks engine version to `8.30.1` through the action input and use `run: false` so the workflow can keep its existing custom scan flags.
- Keep secret removal in Python: Gitleaks findings are used to remove each detected secret value and replace it with an empty string before any AI request.
- Keep the redaction check in the fetch job and fail closed if Gitleaks cannot scan or produce a valid report.
- Correct the AI system prompt: it now describes empty-string replacement instead of the obsolete `[REDACTED:...]` marker.
- The Marketplace action installs the CLI and adds it to PATH; the existing Python redactor still invokes the CLI to obtain exact secret values for removal. The action does not itself replace values in the AI input.

## Offline verification
```bash
python -m py_compile ai_review.py redact.py github_review.py
python ai_review.py --self-test
python -m unittest discover -s tests -v
```

The self-test uses a mocked model and makes no live OpenRouter request. A GitHub Actions run is required to verify the Marketplace action installation and complete workflow.
