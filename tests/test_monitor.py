import copy
import json
from pathlib import Path

from cvss_vagt.__main__ import (
    DEFAULT_VENDORS,
    detect_vendors,
    event_fingerprint,
    extract_best_cvss,
    merge_pending,
    merge_vulnerabilities,
    normalize_cve,
    remove_processed_nonqualifying,
)

FIXTURE = Path(__file__).parent / "fixtures" / "nvd_sample.json"


def sample_cves():
    payload = json.loads(FIXTURE.read_text(encoding="utf-8"))
    return [item["cve"] for item in payload["vulnerabilities"]]


def test_vendor_detection_uses_cpe_aliases_and_official_domains():
    microsoft, citrix, fortinet, _, unrelated = sample_cves()
    assert detect_vendors(microsoft) == ["microsoft"]
    assert detect_vendors(citrix) == ["citrix"]
    assert detect_vendors(fortinet) == ["fortinet"]
    assert detect_vendors(unrelated) == []


def test_cvss_extraction_prefers_highest_available_score():
    cve = sample_cves()[0]
    cve["metrics"]["cvssMetricV40"] = [{
        "source": "vendor@example.org",
        "cvssData": {"version": "4.0", "baseScore": 8.7, "baseSeverity": "HIGH", "vectorString": "CVSS:4.0/test"},
    }]
    best = extract_best_cvss(cve)
    assert best["score"] == 9.8
    assert best["severity"] == "CRITICAL"


def test_normalization_applies_vendor_and_score_filters():
    normalized = [normalize_cve(cve, DEFAULT_VENDORS, 7.0) for cve in sample_cves()]
    assert [item["id"] for item in normalized if item] == ["CVE-2026-10001", "CVE-2026-10002", "CVE-2026-10003"]
    assert normalized[0]["url"].startswith("https://msrc.microsoft.com/")


def test_merge_detects_new_and_score_change_without_duplicates():
    current = normalize_cve(sample_cves()[0], DEFAULT_VENDORS, 7.0)
    history, events = merge_vulnerabilities([], [current], 100)
    assert len(history) == 1
    assert events[0]["change_type"] == "new"

    unchanged_history, unchanged_events = merge_vulnerabilities(history, [current], 100)
    assert len(unchanged_history) == 1
    assert unchanged_events == []

    changed = copy.deepcopy(current)
    changed["score"] = 10.0
    changed["severity"] = "CRITICAL"
    changed_history, changed_events = merge_vulnerabilities(history, [changed], 100)
    assert changed_history[0]["score"] == 10.0
    assert changed_events[0]["change_type"] == "changed"
    assert changed_events[0]["fingerprint"] == event_fingerprint(changed)


def test_processed_record_is_removed_when_it_falls_below_threshold():
    item = normalize_cve(sample_cves()[0], DEFAULT_VENDORS, 7.0)
    assert remove_processed_nonqualifying([item], {item["id"]}, set()) == []
    assert remove_processed_nonqualifying([item], {"CVE-2026-99999"}, set()) == [item]


def test_new_score_supersedes_older_pending_event_for_same_cve():
    item = normalize_cve(sample_cves()[0], DEFAULT_VENDORS, 7.0)
    old = {"fingerprint": event_fingerprint(item), "change_type": "new", "vulnerability": item, "delivered_channels": ["email"]}
    changed = copy.deepcopy(item)
    changed["score"] = 10.0
    new = {"fingerprint": event_fingerprint(changed), "change_type": "changed", "vulnerability": changed, "delivered_channels": []}
    pending = merge_pending([old], [new])
    assert len(pending) == 1
    assert pending[0]["vulnerability"]["score"] == 10.0
