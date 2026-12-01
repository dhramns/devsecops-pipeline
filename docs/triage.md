# Triaging findings

A pipeline that reports 400 findings nobody reads is worse than useless. This is how findings get handled.

## Severity to action

| Severity | Release | Fix within | Owner |
|---|---|---|---|
| Critical / High (exploitable) | **Blocked** | Before release | Dev team, with security sign-off |
| Medium | Allowed | 30 days | Dev team backlog |
| Low / Info | Allowed | Best effort | Tuned out if noisy |

## False positives and accepted risk

- **ZAP:** set the rule to `IGNORE` in `.zap/rules.tsv`, with a comment in the PR explaining why.
- **Semgrep:** add `# nosemgrep: <rule-id>` on the line, with a reason.
- **Trivy:** add the CVE to `.trivyignore` with an expiry date and a ticket reference.

Every suppression goes through code review. A suppression with no reason gets rejected.

## Passive vs active scanning

- **Every PR runs the baseline scan.** It's passive: it spiders and inspects responses without attacking anything, and takes about 2 minutes.
- **The full scan runs weekly.** It actively injects payloads and takes 30–60 minutes. Only run it against environments you own and are allowed to attack.
