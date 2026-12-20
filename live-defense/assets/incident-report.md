# Incident INC-YYYYMMDD-xxxxxxxx: one-line title

<!-- Save as incidents/INC-….md. Quote payloads in code spans. Never paste
passwords, tokens, cookies, request bodies or other people's personal data.
Write "unknown" rather than guess. -->

| | |
|---|---|
| Status | open · contained · resolved · closed |
| Severity | critical · high · medium · low |
| Detected | 2026-12-20T10:05:00Z, by detect.py (watch cycle) or by a person |
| Contained | time, or "not yet" |
| Resolved | time the fix went live |
| Project | Vercel project id; production deployment id at detection |
| Handled by | the agent, and the people involved |
| Personal data at risk | no · possible · confirmed (see Notification) |

## Summary

Three to five sentences for someone who reads nothing else: what happened,
what was done, whether the attack succeeded, whether data is at risk, and
what is still open.

## Timeline (UTC)

| Time | Event |
|---|---|
| 10:01:12 | first malicious request from 203.0.113.20 (`recon.sensitive-file`) |
| 10:05:00 | detect.py reports INC-… (high, score 132) |
| 10:06:30 | A-… block-ip deny 6h applied and verified in the active config |

## What happened

- **Sources**: addresses, networks, user agents, campaign membership.
- **Technique**: rule ids, behaviours, ATT&CK ids from the incident.
- **Targets**: routes and parameters.
- **Evidence**: a few representative requests, in code spans, for example
  `GET /api/search?q=1'%20UNION%20SELECT…` → 500, app error
  `syntax error at or near "UNION"` (request id …).

## Actions taken

| Action id | Action | Target | Mode | Expires | Approved by | Verified | Status |
|---|---|---|---|---|---|---|---|
| A-… | block-ip | 203.0.113.20 | deny | 2026-12-20T16:06Z | tier 1, automatic | yes, ip_… | applied |

Actions refused by the gateway or waiting for approval, and why.

## Impact assessment

- Did any request succeed? Evidence for and against.
- Data read or changed:
- Accounts affected:
- Secrets possibly exposed, and rotation status:
- Availability and cost:
- Confidence: confirmed · likely · unlikely · ruled out, and what would change it.

## Root cause and fix

- **Flaw**: file and function, and why it was exploitable.
- **Fix**: commit or pull request, regression test, deployed when.
- **Siblings**: other routes with the same pattern, checked and fixed.

## Notification

- Personal data involved:
- Decision: notify or not (ANPD, supervisory authority, the people affected,
  customers), who decided, when, and why.
- Deadline: LGPD 3 business days, GDPR 72 hours, counted from awareness at
  this time:

## Follow-ups

| Item | Owner | Due |
|---|---|---|
| | | |

## Appendix

- detect.py input range, formats and warnings.
- Evidence set location and the hash of its `SHA256SUMS`.
- Audit log: chain status at close (`respond.py status`).
