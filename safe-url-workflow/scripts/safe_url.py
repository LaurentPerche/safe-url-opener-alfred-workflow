#!/usr/bin/env python3
import base64
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Dict, List, Optional


SAFE = "safe"
UNKNOWN = "unknown"
ERROR = "error"
UNSAFE = "unsafe"
ERROR_RISK = 20
SAFE_ICON = "icons/safe.png"
CAUTION_ICON = "icons/caution.png"
BLOCKED_ICON = "icons/blocked.png"
SETUP_ICON = "icons/setup.png"


@dataclass
class CheckResult:
    provider: str
    status: str
    risk: int
    reason: str
    url: Optional[str] = None


def timeout_seconds() -> float:
    try:
        return max(2.0, float(os.environ.get("SAFE_URL_TIMEOUT_SECONDS", "8")))
    except ValueError:
        return 8.0


def block_threshold() -> int:
    try:
        return min(100, max(1, int(os.environ.get("SAFE_URL_BLOCK_THRESHOLD", "50"))))
    except ValueError:
        return 50


def http_json(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    data: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    body = None
    request_headers = dict(headers or {})
    if data is not None:
        body = json.dumps(data).encode("utf-8")
        request_headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=body, headers=request_headers, method=method)
    with urllib.request.urlopen(request, timeout=timeout_seconds()) as response:
        raw = response.read().decode("utf-8")
        return json.loads(raw) if raw else {}


def http_form_json(url: str, headers: Dict[str, str], form: Dict[str, str]) -> Dict[str, Any]:
    body = urllib.parse.urlencode(form).encode("utf-8")
    request_headers = dict(headers)
    request_headers["Content-Type"] = "application/x-www-form-urlencoded"
    request = urllib.request.Request(url, data=body, headers=request_headers, method="POST")
    with urllib.request.urlopen(request, timeout=timeout_seconds()) as response:
        raw = response.read().decode("utf-8")
        return json.loads(raw) if raw else {}


def get_clipboard() -> str:
    try:
        completed = subprocess.run(
            ["/usr/bin/pbpaste"],
            check=True,
            capture_output=True,
            text=True,
            timeout=2,
        )
        return completed.stdout.strip()
    except Exception:
        return ""


def normalize_url(value: str) -> Optional[str]:
    value = value.strip()
    if not value:
        return None
    parsed = urllib.parse.urlparse(value)
    if not parsed.scheme and "." in value.split("/")[0]:
        value = "https://" + value
        parsed = urllib.parse.urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return None
    return value


def vt_url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def check_virustotal(url: str, api_key: str) -> CheckResult:
    report_url = f"https://www.virustotal.com/api/v3/urls/{vt_url_id(url)}"
    try:
        payload = http_json(report_url, headers={"x-apikey": api_key})
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return CheckResult("VirusTotal", UNKNOWN, 0, "no existing URL report")
        return CheckResult("VirusTotal", ERROR, ERROR_RISK, f"HTTP {error.code}")
    except Exception as error:
        return CheckResult("VirusTotal", ERROR, ERROR_RISK, str(error))

    attributes = payload.get("data", {}).get("attributes", {})
    stats = attributes.get("last_analysis_stats", {}) or {}
    malicious = int(stats.get("malicious") or 0)
    suspicious = int(stats.get("suspicious") or 0)
    harmless = int(stats.get("harmless") or 0)
    undetected = int(stats.get("undetected") or 0)
    reason = f"{malicious} malicious, {suspicious} suspicious, {harmless} harmless, {undetected} undetected"
    link = attributes.get("last_final_url") or f"https://www.virustotal.com/gui/url/{vt_url_id(url)}"
    risk = min(100, malicious * 20 + suspicious * 10)
    if malicious > 0 or suspicious > 0:
        return CheckResult("VirusTotal", UNSAFE, risk, reason, link)
    if harmless > 0 or undetected > 0:
        return CheckResult("VirusTotal", SAFE, 0, reason, link)
    return CheckResult("VirusTotal", UNKNOWN, 0, "report has no scanner verdicts", link)


def check_google_safe_browsing(url: str, api_key: str) -> CheckResult:
    endpoint = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
    request_url = endpoint + "?" + urllib.parse.urlencode({"key": api_key})
    body = {
        "client": {"clientId": "safe-url-alfred", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        payload = http_json(request_url, method="POST", data=body)
    except urllib.error.HTTPError as error:
        return CheckResult("Google Safe Browsing", ERROR, ERROR_RISK, f"HTTP {error.code}")
    except Exception as error:
        return CheckResult("Google Safe Browsing", ERROR, ERROR_RISK, str(error))

    matches = payload.get("matches") or []
    if matches:
        threats = sorted({match.get("threatType", "THREAT") for match in matches})
        return CheckResult("Google Safe Browsing", UNSAFE, 100, ", ".join(threats))
    return CheckResult("Google Safe Browsing", SAFE, 0, "no threat matches")


def check_urlhaus(url: str, auth_key: str) -> CheckResult:
    try:
        payload = http_form_json(
            "https://urlhaus-api.abuse.ch/v1/url/",
            headers={"Auth-Key": auth_key},
            form={"url": url},
        )
    except urllib.error.HTTPError as error:
        return CheckResult("URLhaus", ERROR, ERROR_RISK, f"HTTP {error.code}")
    except Exception as error:
        return CheckResult("URLhaus", ERROR, ERROR_RISK, str(error))

    status = payload.get("query_status")
    if status == "no_results":
        return CheckResult("URLhaus", SAFE, 0, "not listed")
    if status == "ok":
        threat = payload.get("threat") or "listed threat"
        url_status = payload.get("url_status") or "unknown status"
        reference = payload.get("urlhaus_reference")
        return CheckResult("URLhaus", UNSAFE, 100, f"{threat}; URL status: {url_status}", reference)
    return CheckResult("URLhaus", UNKNOWN, 0, str(status or "unexpected response"))


def run_checks(url: str) -> List[CheckResult]:
    checks: List[CheckResult] = []
    vt_key = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
    google_key = os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
    urlhaus_key = os.environ.get("URLHAUS_AUTH_KEY", "").strip()

    if vt_key:
        checks.append(check_virustotal(url, vt_key))
    if google_key:
        checks.append(check_google_safe_browsing(url, google_key))
    if urlhaus_key:
        checks.append(check_urlhaus(url, urlhaus_key))
    return checks


def alfred_item(
    title: str,
    subtitle: str,
    arg: str = "",
    valid: bool = False,
    uid: str = "safe-url",
    icon: str = "",
) -> Dict[str, Any]:
    item: Dict[str, Any] = {
        "uid": uid,
        "title": title,
        "subtitle": subtitle,
        "valid": valid,
    }
    if arg:
        item["arg"] = arg
    if icon:
        item["icon"] = {"path": icon}
    return item


def output(items: List[Dict[str, Any]]) -> None:
    print(json.dumps({"items": items}, ensure_ascii=False))


def domain_label(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    host = parsed.netloc or parsed.path
    if "@" in host:
        host = host.rsplit("@", 1)[1]
    host = host.split(":", 1)[0].lower()
    if host.startswith("www."):
        host = host[4:]
    return host or url


def virustotal_badge(reason: str, status: str) -> str:
    match = re.search(r"(\d+) malicious, (\d+) suspicious", reason)
    if match:
        malicious = int(match.group(1))
        suspicious = int(match.group(2))
        if malicious or suspicious:
            parts = []
            if malicious:
                parts.append(f"{malicious}M")
            if suspicious:
                parts.append(f"{suspicious}S")
            return "VT " + " ".join(parts)
        return "VT clean"
    if status == ERROR:
        return "VT error"
    if status == UNKNOWN:
        return "VT unknown"
    return "VT clear"


def provider_badge(check: CheckResult) -> str:
    if check.provider == "VirusTotal":
        return virustotal_badge(check.reason, check.status)
    if check.provider == "Google Safe Browsing":
        if check.status == UNSAFE:
            return "GSB " + check.reason.split(",", 1)[0].strip()
        if check.status == ERROR:
            return "GSB error"
        if check.status == UNKNOWN:
            return "GSB unknown"
        return "GSB clear"
    if check.provider == "URLhaus":
        if check.status == UNSAFE:
            return "URLhaus listed"
        if check.status == ERROR:
            return "URLhaus error"
        if check.status == UNKNOWN:
            return "URLhaus unknown"
        return "URLhaus clear"
    if check.status == ERROR:
        return f"{check.provider} error"
    if check.status == UNSAFE:
        return f"{check.provider} hit"
    return f"{check.provider} clear"


def verdict_for(score: int, threshold: int) -> Dict[str, str]:
    if score >= threshold:
        return {"state": "blocked", "icon": BLOCKED_ICON, "operator": ">="}
    if score > 0:
        return {"state": "caution", "icon": CAUTION_ICON, "operator": "<"}
    return {"state": "safe", "icon": SAFE_ICON, "operator": "<"}


def summarize_checks(checks: List[CheckResult], risk_score: int, threshold: int) -> str:
    verdict = verdict_for(risk_score, threshold)
    badges = " | ".join(provider_badge(check) for check in checks)
    summary = f"Risk {risk_score} {verdict['operator']} {threshold} | {len(checks)} checks"
    if risk_score and risk_score < threshold:
        errors = sum(1 for check in checks if check.status == ERROR)
        if errors:
            summary += f" | {errors} provider errors | opens by threshold"
    if badges:
        summary += f" | {badges}"
    return summary


def risk_score(checks: List[CheckResult]) -> int:
    return min(100, sum(max(0, check.risk) for check in checks))


def main() -> int:
    url = normalize_url(get_clipboard())
    if not url:
        output(
            [
                alfred_item(
                    "No URL in clipboard",
                    "Copy an http or https URL, then type safe.",
                    valid=False,
                    icon=SETUP_ICON,
                )
            ]
        )
        return 0

    checks = run_checks(url)
    if not checks:
        output(
            [
                alfred_item(
                    "Safe URL is not configured",
                    "Set at least one API key: VirusTotal, Google Safe Browsing, or URLhaus.",
                    valid=False,
                    icon=SETUP_ICON,
                )
            ]
        )
        return 0

    threshold = block_threshold()
    score = risk_score(checks)
    details = summarize_checks(checks, score, threshold)
    domain = domain_label(url)
    verdict = verdict_for(score, threshold)
    if score >= threshold:
        output([alfred_item(f"Blocked: {domain}", details, valid=False, icon=verdict["icon"])])
        return 0

    if score > 0:
        output([alfred_item(f"Allowed with caution: {domain}", details, arg=url, valid=True, icon=verdict["icon"])])
        return 0

    output([alfred_item(f"Safe: open {domain}", details, arg=url, valid=True, icon=verdict["icon"])])
    return 0


if __name__ == "__main__":
    sys.exit(main())
