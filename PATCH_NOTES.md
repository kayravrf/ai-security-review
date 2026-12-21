# AI Security Review Pipeline – patched Python modules

Replace the existing `ai_review.py` and `redact.py` with these versions.

## Changes
- Validate model list, API key, and chunk limits before making requests.
- Chunk by both line count and character count, including unusually long single lines.
- Add bounded retry/backoff for transient OpenRouter 429/5xx and connection/timeout failures.
- Validate the OpenRouter response shape and reject empty model output with a clear error.
- Replace detected secret values with an empty string before sending content to the model.
- Scan pull request commits with the official `gitleaks/gitleaks-action`.
- Add recognition for fine-grained GitHub personal access tokens.
- Implement the previously advertised `--self-test` mode.

## Offline verification
```bash
python -m py_compile ai_review.py redact.py
python ai_review.py --self-test
```

No live OpenRouter request is made by the self-test. The modules still need to be integrated with the repository's GitHub Actions workflow and verified with a real test PR before delivery can be called end-to-end complete.
