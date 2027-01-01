# ai-security-review

GitHub Actions workflows for secret scanning and AI-assisted security review.

## How it works

1. The third-party [BetterLeaks Action](https://github.com/marketplace/actions/betterleaks-action) (`dortort/betterleaks-action@v1`) scans with the latest BetterLeaks version.
2. `build_diff.py` reads the report and blanks the lines that contain secrets.
3. The redacted text is sent to the AI models.
4. The result is posted as a comment.

## Setup

Upload the files, including the `.github` folder, to the repository root. A pull request that adds these files can be reviewed right away. Then add these under **Settings → Secrets and variables → Actions**:

| Name | Type | Description |
|---|---|---|
| `OPENROUTER_API_KEY` | Repository secret | API key for the AI models |
| `AI_MODELS` | Variable | Comma-separated models; each one reviews separately |

## API key safety (private repository without approval step)

GitHub offers required reviewers in private repositories only on Enterprise, so this version has no approval step. Anyone with write access can change the workflow and read the key.

- Use a separate OpenRouter key for this repository and set a low credit limit on it.
- Give write access only to people you trust, and check changes to `.github` and Python files.
- Replace the key if someone loses access or you see unexpected usage.

## Diff scan (default)

Opening or updating a pull request against `main` reviews only the added lines. The result is posted as a PR comment.

## Full-branch scan

Use this to review a whole branch, for example to find existing technical debt.

1. Go to **Actions → AI Security Review → Run workflow**.
2. Select the branch and choose `full_branch` as the scan mode.
3. The result is posted as a **commit comment** on the scanned commit.

For large branches, run with **estimate_only** first: it shows the number of requests and tokens without calling any AI. Then untick it. You can limit the run with **paths** (for example `src/auth/ api/`).

Requests run in parallel. The progress is in the job log, and after about 5 hours 20 minutes no new requests are sent. The full report is the `ai-review-report` artifact (kept 7 days); the comment is truncated. A failed or stopped run cannot be resumed.

## Secret scan

The `BetterLeaks` workflow runs on pull requests, on pushes to `main`, and manually. Its report is the `betterleaks-results` artifact. Rules are in `.betterleaks.toml`. The review uses the config and scripts from the pull request (or the selected branch), so you can test changes before merging.

## Limitations

- `tests/`, lock files, vendored folders and binary files are not sent to the AI.
- Pull requests from forks do not get an AI review.
- Secret scanners can miss secrets.
- This is a static review, not a penetration test.
- Anyone with write access can change the rules, scripts or workflow in their branch, which can send secrets to the AI. Review such changes carefully.
