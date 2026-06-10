# Version History

Cumulative estimated implementation effort: ~4.5 hours

## 1.1 - Alfred UI Polish And Multi-Provider Threshold Release

Release date: 2026-06-10

Estimated implementation-and-release effort: ~30 minutes for release publishing after the workflow implementation work.

Packaged artifact:

- `Safe.URL.Opener.alfredworkflow`
- SHA-256: `3086bfb28ab393e02ae71c4a4658f6af5278ec04ba9633dd74cbf0c3fd9d78a8`

Release link:

- https://github.com/LaurentPerche/safe-url-opener-alfred-workflow/releases/tag/1.1

Shipped:

- Publishes the latest Alfred UI Polish workflow as a GitHub release asset.
- Includes dynamic safe, caution, blocked, and setup icons in Alfred results.
- Uses compact provider badges for VirusTotal, Google Safe Browsing, and URLhaus.
- Keeps configurable `SAFE_URL_BLOCK_THRESHOLD` scoring behavior from the latest workflow.

Tested:

- Alfred `info.plist` validation.
- Python syntax validation.
- Mocked Alfred JSON output for safe, caution, blocked, unconfigured, and invalid URL states.
- Packaged workflow archive contents.

Not tested:

- Live provider API calls in this release environment, because provider keys are configured locally in Alfred and are not stored in the repository.

## v1.0.0 - Initial Public Workflow

Estimated implementation effort: ~4 hours

Packaged artifact:

- `Safe URL.alfredworkflow`
- SHA-256: `3086bfb28ab393e02ae71c4a4658f6af5278ec04ba9633dd74cbf0c3fd9d78a8`

Shipped:

- Alfred keyword `safe` checks the clipboard URL before opening it.
- Supports VirusTotal, Google Safe Browsing, and URLhaus API keys.
- Works with any one provider, with improved coverage when multiple providers are configured.
- Uses configurable `SAFE_URL_BLOCK_THRESHOLD`, default `50`.
- Shows compact Alfred verdicts with dynamic safe, caution, blocked, and setup icons.
- Blocks invalid clipboard input, missing configuration, and URLs whose score meets or exceeds the threshold.

Tested:

- Alfred `info.plist` validation.
- Python syntax validation.
- Mocked Alfred JSON output for safe, caution, blocked, unconfigured, and invalid URL states.
- Packaged workflow archive contents.

Not tested:

- Live provider API calls in this release environment, because provider keys are configured locally in Alfred and are not stored in the repository.
