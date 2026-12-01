#!/usr/bin/env python3
"""Turn a ZAP JSON report into a Markdown summary and JUnit XML, and gate on risk.

    python scripts/zap_report.py report_json.json --markdown zap.md --junit zap-junit.xml --fail-on high

Exit code 1 when any alert is at or above --fail-on, so CI can block a release.
JUnit output lets Azure DevOps / GitLab / Jenkins show findings in their test tabs.
"""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

RISK_NAMES = {0: "Informational", 1: "Low", 2: "Medium", 3: "High"}
RISK_LEVELS = {"none": 99, "info": 0, "low": 1, "medium": 2, "high": 3}
RISK_ICON = {3: "🔴", 2: "🟠", 1: "🟡", 0: "🔵"}
_TAG_RE = re.compile(r"<[^>]+>")


@dataclass
class Alert:
    plugin_id: str
    name: str
    risk: int
    confidence: int
    count: int
    cwe: str
    solution: str
    urls: list[str] = field(default_factory=list)

    @property
    def risk_name(self) -> str:
        return RISK_NAMES.get(self.risk, "Unknown")


def strip_html(text: str) -> str:
    return " ".join(html.unescape(_TAG_RE.sub(" ", text or "")).split())


def load_alerts(path: Path) -> tuple[list[Alert], list[str]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    alerts: list[Alert] = []
    sites: list[str] = []
    for site in data.get("site", []):
        sites.append(site.get("@name", ""))
        for a in site.get("alerts", []):
            instances = a.get("instances", [])
            alerts.append(
                Alert(
                    plugin_id=str(a.get("pluginid", "")),
                    name=a.get("name") or a.get("alert", "Unnamed alert"),
                    risk=int(a.get("riskcode", 0)),
                    confidence=int(a.get("confidence", 0)),
                    count=int(a.get("count", len(instances))),
                    cwe=str(a.get("cweid", "")),
                    solution=strip_html(a.get("solution", "")),
                    urls=sorted({i.get("uri", "") for i in instances if i.get("uri")}),
                )
            )
    alerts.sort(key=lambda x: (-x.risk, x.name))
    return alerts, sites


def to_markdown(alerts: list[Alert], sites: list[str], fail_level: int) -> str:
    lines = ["## 🛡️ ZAP DAST results", ""]
    if sites:
        lines += [f"Target: {', '.join(f'`{s}`' for s in sites)}", ""]

    totals = {level: sum(1 for a in alerts if a.risk == level) for level in (3, 2, 1, 0)}
    lines += [
        "| High | Medium | Low | Info |",
        "|:---:|:---:|:---:|:---:|",
        f"| {totals[3]} | {totals[2]} | {totals[1]} | {totals[0]} |",
        "",
    ]

    if not alerts:
        lines.append("No alerts raised. ✅")
        return "\n".join(lines) + "\n"

    lines += ["| Risk | Alert | CWE | Instances | Example URL |", "|---|---|---|---:|---|"]
    for a in alerts:
        cwe = f"[CWE-{a.cwe}](https://cwe.mitre.org/data/definitions/{a.cwe}.html)" if a.cwe not in ("", "-1", "0") else ""
        example = f"`{a.urls[0]}`" if a.urls else ""
        lines.append(f"| {RISK_ICON.get(a.risk, '')} {a.risk_name} | {a.name} | {cwe} | {a.count} | {example} |")

    blocking = [a for a in alerts if a.risk >= fail_level]
    lines.append("")
    if blocking:
        lines.append(f"**❌ {len(blocking)} alert(s) at or above the release gate.**")
    else:
        lines.append("**✅ Nothing at or above the release gate.**")
    return "\n".join(lines) + "\n"


def to_junit(alerts: list[Alert], fail_level: int) -> str:
    failures = sum(1 for a in alerts if a.risk >= fail_level)
    suite = ET.Element("testsuite", name="ZAP DAST", tests=str(len(alerts)), failures=str(failures))
    for a in alerts:
        case = ET.SubElement(suite, "testcase", classname=f"zap.{a.risk_name.lower()}", name=f"[{a.plugin_id}] {a.name}")
        detail = f"Risk: {a.risk_name}\nCWE: {a.cwe}\nInstances: {a.count}\nURLs:\n" + "\n".join(a.urls[:20])
        if a.solution:
            detail += f"\n\nSolution: {a.solution}"
        if a.risk >= fail_level:
            failure = ET.SubElement(case, "failure", message=f"{a.risk_name}: {a.name}", type=a.risk_name)
            failure.text = detail
        else:
            ET.SubElement(case, "system-out").text = detail
    ET.indent(suite)
    return ET.tostring(suite, encoding="unicode", xml_declaration=True) + "\n"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("report", type=Path, help="ZAP JSON report (-J)")
    p.add_argument("--markdown", type=Path)
    p.add_argument("--junit", type=Path)
    p.add_argument("--fail-on", choices=sorted(RISK_LEVELS), default="high")
    args = p.parse_args(argv)

    fail_level = RISK_LEVELS[args.fail_on]
    alerts, sites = load_alerts(args.report)

    md = to_markdown(alerts, sites, fail_level)
    if args.markdown:
        args.markdown.write_text(md, encoding="utf-8")
    else:
        sys.stdout.write(md)
    if args.junit:
        args.junit.write_text(to_junit(alerts, fail_level), encoding="utf-8")

    return 1 if any(a.risk >= fail_level for a in alerts) else 0


if __name__ == "__main__":
    sys.exit(main())
