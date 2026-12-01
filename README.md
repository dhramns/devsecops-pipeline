# DevSecOps Pipeline Reference

[![devsecops](https://github.com/dhramns/devsecops-pipeline/actions/workflows/devsecops.yml/badge.svg)](https://github.com/dhramns/devsecops-pipeline/actions/workflows/devsecops.yml)

A working security pipeline covering the main layers: **secrets → SAST → dependencies and IaC → container image → DAST**. It runs against [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/), an application that is *deliberately* vulnerable, so there's always something real to find.

## Stages

| Stage | Tool | Runs | Output |
|---|---|---|---|
| Secrets | Gitleaks (full git history) | every push | Fails on any secret |
| SAST | Semgrep (`p/default`, `p/secrets`) | every push | SARIF → GitHub code scanning |
| Dependencies + IaC | Trivy `fs` (vuln, misconfig, secret) | every push | SARIF, fails on HIGH/CRITICAL |
| Container image | Trivy `image` | every push | SARIF |
| DAST | OWASP ZAP baseline (passive) | every push / PR | Markdown summary + JUnit + HTML |
| DAST | OWASP ZAP full (active) | weekly | Same |

```mermaid
flowchart LR
  C[Commit] --> S[Gitleaks]
  C --> A[Semgrep SAST]
  C --> F[Trivy fs<br/>deps + IaC]
  C --> I[Trivy image]
  C --> T[Unit tests] --> D[ZAP DAST<br/>vs Juice Shop]
  A & F & I --> CS[(GitHub code scanning)]
  D --> G{Risk >= High?}
  G -->|yes| X[Block release]
  G -->|no| OK[Pass]
```

## The interesting bit: `scripts/zap_report.py`

ZAP's raw output is hard to act on. This script turns the JSON report into:

- a **Markdown summary** for the GitHub job summary or Azure DevOps run summary, with risk counts, CWE links and example URLs
- **JUnit XML**, so findings show up in a CI system's test tab like failed tests
- an **exit code** for the release gate (`--fail-on high|medium|low|none`)

It uses only the standard library and has unit tests against a fixture report.

```bash
python scripts/zap_report.py report_json.json --markdown zap.md --junit zap.xml --fail-on high
```

## Azure DevOps

[`azure-pipelines/dast.yml`](azure-pipelines/dast.yml) is the same DAST stage for Azure DevOps. It runs ZAP in Docker, gates on risk, and publishes JUnit to the Tests tab.

## Tuning

- `.zap/rules.tsv` sets each ZAP rule to `IGNORE`, `WARN` or `FAIL`. Injection and XSS rules are `FAIL`. Noisy informational rules are `IGNORE`.
- The DAST gate is **advisory by default**, because the target is meant to be vulnerable. Set the repo variable `ENFORCE_GATE=true` to make it block.
- [docs/triage.md](docs/triage.md) explains how findings are prioritised and suppressed.

## Using this on your own app

Replace the `services.app.image` and the `target` URL with your own staging app. Only run the **full (active)** scan against systems you own or have written permission to test.
