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
| `OPENROUTER_API_KEY` | Environment secret (`ai-review`) | API key for the AI models |
| `AI_MODELS` | Variable | Models to use |

## Approval before the API key is used

1. Under **Settings → Environments**, create `ai-review`.
2. Enable **Required reviewers** and add yourself. Leave **Prevent self-review** off if you are the only reviewer.
3. Add `OPENROUTER_API_KEY` as a secret of this environment and **delete the repository secret** with the same name.

Each AI review then waits for **Review deployments → Approve**. Check changes to workflows and Python files before approving. Required reviewers work on public repositories; private repositories need GitHub Enterprise.

## Diff scan (default)

Opening or updating a pull request against `main` reviews only the added lines. The result is posted as a PR comment.

## Full-branch scan

Use this to review a whole branch, for example to find existing technical debt.

1. Go to **Actions → AI Security Review → Run workflow**.
2. Select the branch and choose `full_branch` as the scan mode.
3. The result is posted as a **commit comment** on the scanned commit.

Large branches are reviewed in several parts, use more API quota, and may hit the 30-minute job limit. Long reports are truncated.

## Secret scan

The `BetterLeaks` workflow runs on pull requests, on pushes to `main`, and manually. Its report is the `betterleaks-results` artifact. Rules are in `.betterleaks.toml`. The review uses the config and scripts from the pull request (or the selected branch), so you can test changes before merging.

## Limitations

- `tests/`, lock files, vendored folders and binary files are not sent to the AI.
- Pull requests from forks do not get an AI review.
- Secret scanners can miss secrets.
- This is a static review, not a penetration test.
- Anyone with write access can change the rules, scripts or workflow in their branch, which can send secrets to the AI. Review such changes carefully.
