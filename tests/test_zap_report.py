from __future__ import annotations

import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import zap_report  # noqa: E402

FIXTURE = Path(__file__).parent / "fixtures" / "zap-report.json"


def test_alerts_are_parsed_and_sorted_by_risk():
    alerts, sites = zap_report.load_alerts(FIXTURE)

    assert sites == ["http://localhost:3000"]
    assert [a.risk for a in alerts] == [3, 2, 1, 0]
    assert alerts[0].name == "Cross Site Scripting (Reflected)"
    assert alerts[1].count == 2
    assert alerts[1].urls == ["http://localhost:3000/", "http://localhost:3000/robots.txt"]


def test_html_is_stripped_from_solutions():
    alerts, _ = zap_report.load_alerts(FIXTURE)

    assert alerts[0].solution == "Validate and encode all output & input."


def test_markdown_summary_counts_and_gate():
    alerts, sites = zap_report.load_alerts(FIXTURE)

    md = zap_report.to_markdown(alerts, sites, fail_level=3)

    assert "| 1 | 1 | 1 | 1 |" in md
    assert "[CWE-79](https://cwe.mitre.org/data/definitions/79.html)" in md
    assert "1 alert(s) at or above the release gate" in md


def test_junit_marks_only_blocking_alerts_as_failures():
    alerts, _ = zap_report.load_alerts(FIXTURE)

    suite = ET.fromstring(zap_report.to_junit(alerts, fail_level=2))

    assert suite.get("tests") == "4"
    assert suite.get("failures") == "2"
    failed = [c.get("name") for c in suite.iter("testcase") if c.find("failure") is not None]
    assert failed == ["[40012] Cross Site Scripting (Reflected)", "[10038] Content Security Policy (CSP) Header Not Set"]


def test_exit_code_follows_threshold(tmp_path):
    assert zap_report.main([str(FIXTURE), "--markdown", str(tmp_path / "a.md"), "--fail-on", "high"]) == 1
    assert zap_report.main([str(FIXTURE), "--markdown", str(tmp_path / "b.md"), "--fail-on", "none"]) == 0


def test_empty_report_passes(tmp_path):
    empty = tmp_path / "empty.json"
    empty.write_text('{"site": [{"@name": "http://x", "alerts": []}]}')

    assert zap_report.main([str(empty), "--markdown", str(tmp_path / "e.md"), "--junit", str(tmp_path / "e.xml")]) == 0
    assert "No alerts raised" in (tmp_path / "e.md").read_text()
