# Safe URL Opener Alfred Workflow

An Alfred workflow that checks the URL in your clipboard before opening it.

Type `safe` in Alfred, and the workflow checks the clipboard URL against whichever threat-intelligence providers you configure. It then shows a compact verdict with a risk score, provider badges, and a colored status icon.

## Download

Import the packaged workflow:

[`Safe.URL.Opener.alfredworkflow`](https://github.com/LaurentPerche/safe-url-opener-alfred-workflow/releases/latest/download/Safe.URL.Opener.alfredworkflow)

Editable workflow source lives in [`safe-url-workflow/`](safe-url-workflow/).

## Providers

Configure one, two, or all three API keys in Alfred workflow variables:

| Variable | Provider |
| --- | --- |
| `VIRUSTOTAL_API_KEY` | VirusTotal URL reports |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Google Safe Browsing |
| `URLHAUS_AUTH_KEY` | URLhaus |

One key is enough to use the workflow. More providers improve coverage and confidence.

## Risk Threshold

The workflow computes a risk score from `0-100` and blocks opening when:

`risk_score >= SAFE_URL_BLOCK_THRESHOLD`

Default threshold: `50`.

Scoring:

- Google Safe Browsing threat match: `100`
- URLhaus listed URL: `100`
- VirusTotal: `malicious * 20 + suspicious * 10`, capped at `100`
- Provider error or timeout: `20`
- Missing API keys: no risk, just less coverage

## Alfred Result UI

The Alfred subtitle uses compact badges:

- `VT 14M 2S`: VirusTotal found 14 malicious and 2 suspicious detections.
- `GSB clear`: Google Safe Browsing did not report a threat.
- `URLhaus listed`: URLhaus lists the URL as a threat.

Verdicts:

- `Safe: open example.com`: score is `0`; pressing Enter opens the URL.
- `Allowed with caution: example.com`: score is below the threshold but not zero; pressing Enter opens the URL.
- `Blocked: example.com`: score meets or exceeds the threshold; pressing Enter does not open the URL.

## Security Notes

This workflow is a safety gate, not a guarantee. Reputation services can miss new threats and can produce false positives.

For privacy, the VirusTotal integration reads the latest URL report instead of submitting unknown URLs for analysis.

This workflow only protects URLs opened through Alfred with the `safe` keyword. It does not globally intercept links opened from browsers, email, chat apps, or other macOS apps.
