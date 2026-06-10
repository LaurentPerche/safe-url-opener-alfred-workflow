# Safe URL Alfred Workflow

Alfred workflow keyword: `safe`

This workflow reads the URL currently in the macOS clipboard, checks it with configured threat-intelligence providers, scores the risk from `0-100`, and only offers an Alfred action to open the URL when the score is below your threshold.

## What It Checks

- VirusTotal URL report, if `VIRUSTOTAL_API_KEY` is set.
- Google Safe Browsing Lookup API v4, if `GOOGLE_SAFE_BROWSING_API_KEY` is set.
- URLhaus URL lookup, if `URLHAUS_AUTH_KEY` is set.

At least one provider must be configured. One API key is enough for the workflow to run; two or three configured providers improve coverage and confidence.

## Risk Scoring

The workflow blocks when:

`risk_score >= SAFE_URL_BLOCK_THRESHOLD`

The default threshold is `50`.

- Google Safe Browsing threat match: `100`.
- URLhaus listed URL: `100`.
- VirusTotal: `malicious * 20 + suspicious * 10`, capped at `100`.
- Provider error or timeout: `20`.
- Missing API keys: no risk, just less coverage.
- Unknown or unlisted result: `0`.

Examples with the default threshold:

- One VirusTotal suspicious engine scores `10`, so the URL opens.
- One VirusTotal malicious engine scores `20`, so the URL opens.
- Three VirusTotal malicious engines score `60`, so the URL is blocked.
- Any Google Safe Browsing threat match or URLhaus listing scores `100`, so the URL is blocked.

## Import

Import the packaged workflow:

`Safe URL.alfredworkflow`

Or import the `safe-url-workflow` folder manually from Alfred's workflow editor.

## Alfred Variables

Set these in Alfred's workflow configuration.

| Variable | Required | Purpose |
| --- | --- | --- |
| `VIRUSTOTAL_API_KEY` | Optional | VirusTotal API v3 key. |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Optional | Google Safe Browsing API key. |
| `URLHAUS_AUTH_KEY` | Optional | URLhaus auth key. |
| `SAFE_URL_BLOCK_THRESHOLD` | Optional | Block when risk is greater than or equal to this number. Default: `50`. |
| `SAFE_URL_TIMEOUT_SECONDS` | Optional | Request timeout. Default: `8`. |

## Use

1. Copy a URL.
2. Open Alfred.
3. Type `safe`.
4. Press Enter only if Alfred shows `Safe: open` or `Allowed with caution`.

Blocked results remain invalid Alfred items, so pressing Enter will not open the URL.

## Alfred Results

Alfred does not support rich inline colors in result subtitles, so the workflow uses dynamic icons and compact badges:

- Green icon: `Safe: open example.com`
- Amber icon: `Allowed with caution: example.com`
- Red icon: `Blocked: example.com`
- Blue/gray icon: setup or clipboard issue

Subtitles are compact verdict summaries, for example:

- `Risk 100 >= 50 | 3 checks | VT 14M 2S | GSB MALWARE | URLhaus listed`
- `Risk 0 < 50 | 3 checks | VT clean | GSB clear | URLhaus clear`
- `Risk 40 < 50 | 3 checks | 2 provider errors | opens by threshold | VT error | GSB error | URLhaus clear`

## Security Notes

This workflow is a safety gate, not a guarantee. Reputation services can miss new threats and can produce false positives. For privacy, the VirusTotal integration reads the latest URL report instead of submitting unknown URLs for analysis.
