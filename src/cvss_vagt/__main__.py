from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import re
import smtplib
import sys
import time
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlparse

import requests

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DEFAULT_DATA_FILE = Path("dashboard/data/vulnerabilities.json")
DEFAULT_VENDORS = ("microsoft", "citrix", "fortinet", "zyxel")
DISPLAY_NAMES = {
    "microsoft": "Microsoft",
    "citrix": "Citrix",
    "fortinet": "Fortinet",
    "zyxel": "Zyxel",
}
VENDOR_CPE_ALIASES = {
    "microsoft": {"microsoft"},
    "citrix": {"citrix", "cloud_software_group"},
    "fortinet": {"fortinet"},
    "zyxel": {"zyxel"},
}
VENDOR_DOMAINS = {
    "microsoft": ("microsoft.com", "msrc.microsoft.com"),
    "citrix": ("citrix.com", "support.citrix.com"),
    "fortinet": ("fortinet.com", "fortiguard.com"),
    "zyxel": ("zyxel.com",),
}


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso_utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def env_bool(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def load_state(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ValueError(f"State file must contain a JSON object: {path}")
    return value


def save_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(state, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    temporary.replace(path)


def request_json(
    session: requests.Session,
    url: str,
    *,
    params: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    attempts: int = 5,
) -> dict[str, Any]:
    last_error: Exception | None = None
    for attempt in range(attempts):
        try:
            response = session.get(url, params=params, headers=headers, timeout=60)
            if response.status_code == 429 or response.status_code >= 500:
                retry_after = response.headers.get("Retry-After")
                delay = float(retry_after) if retry_after and retry_after.isdigit() else min(2**attempt, 30)
                print(f"Temporary HTTP {response.status_code}; retrying in {delay:.0f}s", file=sys.stderr)
                time.sleep(delay)
                continue
            response.raise_for_status()
            payload = response.json()
            if not isinstance(payload, dict):
                raise ValueError("Expected a JSON object from NVD")
            return payload
        except (requests.RequestException, ValueError) as exc:
            last_error = exc
            if attempt + 1 < attempts:
                time.sleep(min(2**attempt, 30))
    raise RuntimeError(f"NVD request failed after {attempts} attempts: {last_error}")


def fetch_nvd_changes(start: datetime, end: datetime, api_key: str | None = None) -> list[dict[str, Any]]:
    session = requests.Session()
    headers = {"User-Agent": "cvss-vagt/1.0 (+GitHub Actions)"}
    if api_key:
        headers["apiKey"] = api_key

    results: list[dict[str, Any]] = []
    start_index = 0
    while True:
        params = {
            "lastModStartDate": iso_utc(start),
            "lastModEndDate": iso_utc(end),
            "resultsPerPage": 2000,
            "startIndex": start_index,
        }
        page = request_json(session, NVD_API_URL, params=params, headers=headers)
        vulnerabilities = page.get("vulnerabilities", [])
        if not isinstance(vulnerabilities, list):
            raise ValueError("NVD response has an invalid vulnerabilities collection")
        results.extend(item.get("cve", {}) for item in vulnerabilities if isinstance(item, dict))
        total = int(page.get("totalResults", len(results)))
        per_page = int(page.get("resultsPerPage", len(vulnerabilities) or 1))
        start_index += per_page
        if start_index >= total or not vulnerabilities:
            break
        if not api_key:
            time.sleep(6)
    return [item for item in results if isinstance(item, dict)]


def walk_values(value: Any, key_name: str) -> Iterable[Any]:
    if isinstance(value, dict):
        for key, nested in value.items():
            if key == key_name:
                yield nested
            yield from walk_values(nested, key_name)
    elif isinstance(value, list):
        for nested in value:
            yield from walk_values(nested, key_name)


def english_description(cve: dict[str, Any]) -> str:
    descriptions = cve.get("descriptions", [])
    if not isinstance(descriptions, list):
        return ""
    for item in descriptions:
        if isinstance(item, dict) and item.get("lang") == "en":
            return str(item.get("value", "")).strip()
    for item in descriptions:
        if isinstance(item, dict) and item.get("value"):
            return str(item["value"]).strip()
    return ""


def reference_urls(cve: dict[str, Any]) -> list[str]:
    values: list[str] = []
    for item in cve.get("references", []) if isinstance(cve.get("references", []), list) else []:
        if isinstance(item, dict) and item.get("url"):
            values.append(str(item["url"]))
    return list(dict.fromkeys(values))


def host_matches(host: str, domains: tuple[str, ...]) -> bool:
    return any(host == domain or host.endswith("." + domain) for domain in domains)


def detect_vendors(cve: dict[str, Any], selected: Iterable[str] = DEFAULT_VENDORS) -> list[str]:
    selected_set = set(selected)
    found: set[str] = set()

    cpe_vendors: set[str] = set()
    for criteria in walk_values(cve.get("configurations", []), "criteria"):
        if not isinstance(criteria, str):
            continue
        parts = criteria.lower().split(":")
        if len(parts) > 3 and parts[0] == "cpe" and parts[1] == "2.3":
            cpe_vendors.add(parts[3])

    for vendor in selected_set:
        if cpe_vendors.intersection(VENDOR_CPE_ALIASES[vendor]):
            found.add(vendor)

    description = english_description(cve).lower()
    references = reference_urls(cve)
    hosts = {urlparse(url).hostname.lower() for url in references if urlparse(url).hostname}
    for vendor in selected_set - found:
        name_match = re.search(rf"\b{re.escape(vendor)}\b", description, flags=re.IGNORECASE)
        domain_match = any(host_matches(host, VENDOR_DOMAINS[vendor]) for host in hosts)
        if name_match or domain_match:
            found.add(vendor)

    return sorted(found, key=lambda value: DEFAULT_VENDORS.index(value))


def extract_best_cvss(cve: dict[str, Any]) -> dict[str, Any] | None:
    metrics = cve.get("metrics", {})
    if not isinstance(metrics, dict):
        return None
    candidates: list[dict[str, Any]] = []
    for metric_name, metric_values in metrics.items():
        if not str(metric_name).startswith("cvssMetric") or not isinstance(metric_values, list):
            continue
        for metric in metric_values:
            if not isinstance(metric, dict):
                continue
            data = metric.get("cvssData", {})
            if not isinstance(data, dict) or data.get("baseScore") is None:
                continue
            try:
                score = float(data["baseScore"])
            except (TypeError, ValueError):
                continue
            candidates.append(
                {
                    "score": score,
                    "severity": str(data.get("baseSeverity") or metric.get("baseSeverity") or "").upper(),
                    "version": str(data.get("version") or metric_name.replace("cvssMetric", "")),
                    "vector": str(data.get("vectorString") or ""),
                    "source": str(metric.get("source") or ""),
                }
            )
    if not candidates:
        return None
    best = max(candidates, key=lambda item: (item["score"], item["version"], item["source"] == "nvd@nist.gov"))
    if not best["severity"]:
        score = best["score"]
        best["severity"] = "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW"
    return best


def preferred_reference(vendors: list[str], references: list[str], cve_id: str) -> str:
    for vendor in vendors:
        for url in references:
            host = (urlparse(url).hostname or "").lower()
            if host_matches(host, VENDOR_DOMAINS[vendor]):
                return url
    return f"https://nvd.nist.gov/vuln/detail/{cve_id}"


def normalize_cve(cve: dict[str, Any], selected_vendors: Iterable[str], minimum_score: float) -> dict[str, Any] | None:
    if str(cve.get("vulnStatus", "")).lower() == "rejected":
        return None
    cve_id = str(cve.get("id") or "").upper()
    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
        return None
    vendors = detect_vendors(cve, selected_vendors)
    if not vendors:
        return None
    cvss = extract_best_cvss(cve)
    if not cvss or cvss["score"] < minimum_score:
        return None
    references = reference_urls(cve)
    description = english_description(cve)
    return {
        "id": cve_id,
        "vendors": [DISPLAY_NAMES[vendor] for vendor in vendors],
        "score": cvss["score"],
        "severity": cvss["severity"],
        "cvss_version": cvss["version"],
        "vector": cvss["vector"],
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "description": description,
        "url": preferred_reference(vendors, references, cve_id),
        "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        "references": references[:10],
    }


def event_fingerprint(vulnerability: dict[str, Any]) -> str:
    material = "|".join(
        [
            str(vulnerability.get("id", "")),
            str(vulnerability.get("score", "")),
            str(vulnerability.get("severity", "")),
            str(vulnerability.get("vector", "")),
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]


def remove_processed_nonqualifying(
    existing: list[dict[str, Any]],
    processed_ids: set[str],
    qualifying_ids: set[str],
) -> list[dict[str, Any]]:
    """Drop records that were reprocessed but no longer meet the configured filter."""
    return [
        item
        for item in existing
        if str(item.get("id")) not in processed_ids or str(item.get("id")) in qualifying_ids
    ]


def merge_vulnerabilities(
    existing: list[dict[str, Any]],
    fetched: list[dict[str, Any]],
    max_history: int,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    by_id = {str(item.get("id")): item for item in existing if isinstance(item, dict) and item.get("id")}
    events: list[dict[str, Any]] = []
    for item in fetched:
        old = by_id.get(item["id"])
        if old is None:
            change_type = "new"
        elif any(old.get(field) != item.get(field) for field in ("score", "severity", "vector")):
            change_type = "changed"
        else:
            change_type = ""
        by_id[item["id"]] = item
        if change_type:
            events.append(
                {
                    "fingerprint": event_fingerprint(item),
                    "change_type": change_type,
                    "vulnerability": item,
                    "delivered_channels": [],
                }
            )
    history = sorted(
        by_id.values(),
        key=lambda item: str(item.get("last_modified") or item.get("published") or ""),
        reverse=True,
    )[:max_history]
    return history, events


def merge_pending(existing: list[dict[str, Any]], new_events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    pending = [item for item in existing if isinstance(item, dict) and item.get("fingerprint")]
    for event in new_events:
        cve_id = event["vulnerability"]["id"]
        pending = [item for item in pending if item.get("vulnerability", {}).get("id") != cve_id]
        pending.append(event)
    deduplicated: dict[str, dict[str, Any]] = {str(item["fingerprint"]): item for item in pending}
    return list(deduplicated.values())[-500:]


def event_label(event: dict[str, Any]) -> str:
    return "Ny" if event.get("change_type") == "new" else "Opdateret"


def send_email(events: list[dict[str, Any]], minimum_score: float, dashboard_url: str | None) -> None:
    host = os.environ["SMTP_HOST"]
    port = int(os.getenv("SMTP_PORT") or "587")
    sender = os.environ["SMTP_FROM"]
    recipients = [value.strip() for value in os.environ["SMTP_TO"].split(",") if value.strip()]
    if not recipients:
        raise ValueError("SMTP_TO does not contain a recipient")

    subject = f"[CVSS-vagt] {len(events)} nye eller ændrede fund (CVSS ≥ {minimum_score:.1f})"
    lines = [subject, ""]
    rows: list[str] = []
    for event in events:
        item = event["vulnerability"]
        vendors = ", ".join(item["vendors"])
        lines.append(f"{event_label(event)}: {item['id']} — {vendors} — CVSS {item['score']:.1f} {item['severity']}")
        lines.append(item["url"])
        lines.append("")
        rows.append(
            "<tr>"
            f"<td>{html.escape(event_label(event))}</td>"
            f"<td><a href=\"{html.escape(item['url'], quote=True)}\">{html.escape(item['id'])}</a></td>"
            f"<td>{html.escape(vendors)}</td>"
            f"<td><strong>{item['score']:.1f}</strong> {html.escape(item['severity'])}</td>"
            f"<td>{html.escape(str(item.get('published') or '')[:10])}</td>"
            "</tr>"
        )
    if dashboard_url:
        lines.extend(["Dashboard:", dashboard_url])
    dashboard_link = f'<p><a href="{html.escape(dashboard_url, quote=True)}">Åbn dashboard</a></p>' if dashboard_url else ""
    html_body = (
        f"<h2>{html.escape(subject)}</h2>"
        "<table style=\"border-collapse:collapse\" border=\"1\" cellpadding=\"7\">"
        "<thead><tr><th>Status</th><th>CVE</th><th>Producent</th><th>CVSS</th><th>Publiceret</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>{dashboard_link}"
        "<p>Kontrollér altid producentens advisory før patching eller mitigering.</p>"
    )

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = sender
    message["To"] = ", ".join(recipients)
    message.set_content("\n".join(lines))
    message.add_alternative(html_body, subtype="html")

    use_ssl = env_bool("SMTP_SSL", False)
    smtp_class = smtplib.SMTP_SSL if use_ssl else smtplib.SMTP
    with smtp_class(host, port, timeout=45) as client:
        if not use_ssl and env_bool("SMTP_STARTTLS", True):
            client.starttls()
        username = os.getenv("SMTP_USER")
        password = os.getenv("SMTP_PASSWORD")
        if username:
            client.login(username, password or "")
        client.send_message(message)


def send_teams(events: list[dict[str, Any]], minimum_score: float, dashboard_url: str | None) -> None:
    shown = events[:12]
    body: list[dict[str, Any]] = [
        {
            "type": "TextBlock",
            "size": "Large",
            "weight": "Bolder",
            "text": f"CVSS-vagt: {len(events)} nye eller ændrede fund",
            "wrap": True,
        },
        {
            "type": "TextBlock",
            "text": f"Microsoft, Citrix, Fortinet og Zyxel · CVSS ≥ {minimum_score:.1f}",
            "isSubtle": True,
            "wrap": True,
        },
    ]
    for event in shown:
        item = event["vulnerability"]
        body.extend(
            [
                {"type": "TextBlock", "separator": True, "weight": "Bolder", "wrap": True,
                 "text": f"[{item['id']}]({item['url']}) · CVSS {item['score']:.1f} {item['severity']}"},
                {"type": "TextBlock", "wrap": True,
                 "text": f"{event_label(event)} · {', '.join(item['vendors'])}\n\n{item['description'][:350]}"},
            ]
        )
    if len(events) > len(shown):
        body.append({"type": "TextBlock", "text": f"+ {len(events) - len(shown)} yderligere fund i dashboardet", "wrap": True})

    card: dict[str, Any] = {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.2",
        "body": body,
    }
    if dashboard_url:
        card["actions"] = [{"type": "Action.OpenUrl", "title": "Åbn dashboard", "url": dashboard_url}]
    payload = {
        "type": "message",
        "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None, "content": card}],
    }
    response = requests.post(os.environ["TEAMS_WEBHOOK_URL"], json=payload, timeout=45)
    response.raise_for_status()


def channel_configured(channel: str) -> bool:
    if channel == "email":
        return all(os.getenv(name) for name in ("SMTP_HOST", "SMTP_FROM", "SMTP_TO"))
    if channel == "teams":
        return bool(os.getenv("TEAMS_WEBHOOK_URL"))
    return False


def deliver_pending(
    pending: list[dict[str, Any]],
    required_channels: list[str],
    minimum_score: float,
    dashboard_url: str | None,
) -> list[dict[str, Any]]:
    senders = {"email": send_email, "teams": send_teams}
    for channel in required_channels:
        unsent = [event for event in pending if channel not in event.get("delivered_channels", [])]
        if not unsent:
            continue
        if channel not in senders:
            print(f"::warning::Unknown notification channel '{channel}'", file=sys.stderr)
            continue
        if not channel_configured(channel):
            print(f"::warning::{channel} is required but not configured; {len(unsent)} notification(s) remain pending", file=sys.stderr)
            continue
        try:
            senders[channel](unsent, minimum_score, dashboard_url)
            for event in unsent:
                event.setdefault("delivered_channels", []).append(channel)
            print(f"Delivered {len(unsent)} notification(s) through {channel}")
        except Exception as exc:  # Notification failure must not block dashboard/state updates.
            print(f"::warning::{channel} delivery failed; it will be retried next run: {exc}", file=sys.stderr)

    return [
        event
        for event in pending
        if not all(channel in event.get("delivered_channels", []) for channel in required_channels)
    ]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Monitorér CVSS 7.0+ for Microsoft, Citrix, Fortinet og Zyxel")
    parser.add_argument("--data-file", type=Path, default=DEFAULT_DATA_FILE)
    parser.add_argument("--fixture", type=Path, help="Læs et lokalt NVD JSON-svar i stedet for at kalde API'et")
    parser.add_argument("--no-notify", action="store_true", help="Spring e-mail og Teams over")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    state = load_state(args.data_file)
    now = utc_now()
    minimum_score = float(os.getenv("MIN_CVSS", str(state.get("min_cvss", 7.0))))
    selected_vendors = tuple(
        value.strip().lower() for value in os.getenv("VENDORS", ",".join(DEFAULT_VENDORS)).split(",") if value.strip()
    )
    unknown = set(selected_vendors) - set(DEFAULT_VENDORS)
    if unknown:
        raise ValueError(f"Unsupported vendor(s): {', '.join(sorted(unknown))}")

    if args.fixture:
        with args.fixture.open("r", encoding="utf-8") as handle:
            payload = json.load(handle)
        raw_cves = [item.get("cve", {}) for item in payload.get("vulnerabilities", []) if isinstance(item, dict)]
        fetch_start = now
    else:
        previous_fetch = parse_datetime(state.get("last_successful_fetch"))
        lookback_hours = int(os.getenv("INITIAL_LOOKBACK_HOURS", "48"))
        overlap_hours = int(os.getenv("FETCH_OVERLAP_HOURS", "2"))
        fetch_start = (previous_fetch - timedelta(hours=overlap_hours)) if previous_fetch else (now - timedelta(hours=lookback_hours))
        fetch_start = max(fetch_start, now - timedelta(days=119))
        raw_cves = fetch_nvd_changes(fetch_start, now, os.getenv("NVD_API_KEY"))

    normalized = [normalize_cve(cve, selected_vendors, minimum_score) for cve in raw_cves]
    qualifying = [item for item in normalized if item is not None]
    processed_ids = {str(cve.get("id", "")).upper() for cve in raw_cves if cve.get("id")}
    qualifying_ids = {item["id"] for item in qualifying}
    existing_history = remove_processed_nonqualifying(
        state.get("vulnerabilities", []), processed_ids, qualifying_ids
    )
    history, new_events = merge_vulnerabilities(
        existing_history,
        qualifying,
        int(os.getenv("MAX_HISTORY", "2000")),
    )

    was_initialized = bool(state.get("initialized"))
    if not was_initialized and not env_bool("INITIAL_NOTIFY", False):
        print(f"Baseline created with {len(history)} qualifying vulnerabilities; historical alerts suppressed")
        new_events = []

    prior_pending = [
        event
        for event in state.get("pending_notifications", [])
        if event.get("vulnerability", {}).get("id") not in (processed_ids - qualifying_ids)
    ]
    pending = merge_pending(prior_pending, new_events)
    required_channels = [] if args.no_notify else [
        value.strip().lower() for value in os.getenv("REQUIRED_CHANNELS", "email,teams").split(",") if value.strip()
    ]
    if not args.no_notify:
        pending = deliver_pending(pending, required_channels, minimum_score, os.getenv("DASHBOARD_URL"))

    updated_state = {
        "schema_version": 1,
        "initialized": True,
        "updated_at": iso_utc(now),
        "last_successful_fetch": iso_utc(now),
        "fetch_window_start": iso_utc(fetch_start),
        "min_cvss": minimum_score,
        "vendors": [DISPLAY_NAMES[vendor] for vendor in selected_vendors],
        "vulnerabilities": history,
        "pending_notifications": pending,
    }
    save_state(args.data_file, updated_state)
    print(
        f"Processed {len(raw_cves)} changed CVEs; {len(qualifying)} matched; "
        f"{len(new_events)} new/changed alert(s); {len(pending)} pending"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
