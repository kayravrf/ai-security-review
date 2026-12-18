# Local AI Security Review test

This project performs a read-only static code review through OpenRouter. It is not a live penetration test and does not execute or probe the target application.

## Requirements

- Python 3.10+
- An OpenRouter API key (keep it private; do not commit it)
- A model ID enabled for your OpenRouter account

## Install and run offline checks

```bash
python -m pip install requests
python -m py_compile ai_review.py redact.py
python ai_review.py --self-test
```

The self-test makes no network request and does not spend API credits.

## Run a real OpenRouter review

Linux/macOS:

```bash
read -s OPENROUTER_API_KEY
export OPENROUTER_API_KEY
python ai_review.py --input test.diff --output review.md --models "YOUR_OPENROUTER_MODEL_ID" --source-label "Local Security Test"
```

Windows PowerShell:

```powershell
$env:OPENROUTER_API_KEY = Read-Host "OpenRouter API key"
python ai_review.py --input test.diff --output review.md --models "YOUR_OPENROUTER_MODEL_ID" --source-label "Local Security Test"
```

Open `review.md` to inspect the generated report. A successful local run verifies the script's real API call and report generation, but does not verify GitHub Actions or PR comments.
