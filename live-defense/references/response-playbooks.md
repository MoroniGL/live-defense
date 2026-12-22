# Response playbooks

One section per attack class, each in the same order: **contain** (through
the gateway), **assess** (did it work?), **fix** (the root cause), **recover**.
Commands assume the skill's `scripts/` directory; every `apply` goes through
`check` first and needs `--reason` and `--incident`.

## Contents

- [Before you start](#before-you-start)
- [Recon and scanning](#recon-and-scanning)
- [Secret and file probes](#secret-and-file-probes)
- [SQL and NoSQL injection](#sql-and-nosql-injection)
- [Cross-site scripting](#cross-site-scripting)
- [Path traversal and file inclusion](#path-traversal-and-file-inclusion)
- [SSRF](#ssrf)
- [Code execution](#code-execution)
- [Credential stuffing and account takeover](#credential-stuffing-and-account-takeover)
- [Floods](#floods)
- [Scrapers and AI crawlers](#scrapers-and-ai-crawlers)
- [Bulk data downloads](#bulk-data-downloads)
- [Prompt injection against the app's own AI features](#prompt-injection-against-the-apps-own-ai-features)
- [Campaigns](#campaigns)
- [Preserving evidence](#preserving-evidence)
- [Rotating secrets](#rotating-secrets)
- [Notification](#notification)
- [Communication](#communication)
- [Closing the incident](#closing-the-incident)

## Before you start

- Start the report file now and keep a UTC timeline as you go.
- Preserve evidence before it expires ([below](#preserving-evidence)).
- Check `respond.py status`: mode, budget left, what is already live.
- One incident at a time, highest severity first. A flood can be cover for a
  quieter attack in the same window, so read all incidents before acting.

## Recon and scanning

`recon` or `enumeration` only, `impact: none`.

- **Contain**: often nothing, since managed rules handle background scanning.
  A persistent scanner gets `block-ip <ip> --mode challenge --ttl 1h`, or a
  short deny. Probes of paths the app never serves get a pattern rule:
  `deny-pattern --path-regex '^/(\.env|\.git/|wp-admin)' --confirm-unused-path`.
- **Assess**: did any probe get a 200? A 200 on a sensitive file is a
  different incident ([below](#secret-and-file-probes)). List what the
  scanner learned: routes that answered, versions in headers, error pages.
- **Fix**: remove what it found that should not be public (debug routes,
  source maps with secrets, default pages, verbose errors).
- **Recover**: nothing to restore. Scanning first and exploiting later is
  normal, so watch the same routes over the next days.

## Secret and file probes

`.env`, `.git/config`, backups, dumps, keys.

- **Contain**: block the source (deny 6h) and add the pattern rule above.
- **Assess**: for each probe, the status and response size. A 200 with a
  plausible size means assume it was read. Check whether the file exists in
  the build output (`public/`, `dist/`, `out/`, `.vercel/output/static`), and
  request the URL yourself to confirm. It is your own site, a plain GET, no
  payload.
- **Fix**: delete the file from the output and from git history if it holds
  secrets, add a test or CI check that fails when such files are in the build,
  and serve only the static directory.
- **Recover**: rotate everything the file contained
  ([checklist](#rotating-secrets)), then redeploy so the CDN stops serving it.

## SQL and NoSQL injection

- **Contain**: `block-ip <ip> --mode deny --ttl 6h` (24h if critical). If
  several sources send it: `deny-pattern --query-key <param> --query-regex
  '(?i)union\s+select|sleep\('` on the targeted parameter. The managed group
  is tier 2: `managed-rule --group sqli --mode log` first, then `--mode deny`
  once the log shows only attacks.
- **Assess**: take the route from `evidence`, the request ids from
  `reached_sink`, and the matching app and database logs. Look for slow
  queries, errors and large result sets in the window, and reads of
  `information_schema` or system tables. Look for writes too: unexpected rows,
  new admin users, changed emails. Stacked queries, file functions or a
  privileged database user mean the database credentials may be exposed.
- **Fix**: parameterized queries everywhere, no string building
  (`$queryRawUnsafe` and template strings passed to `raw()` are the usual
  culprits); schema validation of input; a database user with the least
  privileges; generic error messages to clients.
- **Recover**: rotate database credentials if exposure is plausible, restore
  changed data from backups, remove accounts the attacker created.

## Cross-site scripting

- **Contain**: block the source. For reflected XSS on one parameter, a
  `deny-pattern --query-key <param> --query-regex '(?i)<script|onerror='`.
- **Assess**: reflected or stored? Search stored content (comments,
  profiles, names) for `<script`, `onerror=`, `javascript:`. Check CSP
  violation reports. Stored XSS that ran in an admin's browser may have
  stolen a session.
- **Fix**: context-aware output encoding, framework escaping (avoid
  `dangerouslySetInnerHTML` and `v-html` with user data), server-side HTML
  sanitizing (DOMPurify) where HTML is allowed, a CSP with nonces, HttpOnly
  and SameSite cookies.
- **Recover**: purge stored payloads; if sessions could be stolen, revoke them
  for the affected users and admins.

## Path traversal and file inclusion

- **Contain**: block the source; the managed `lfi` group (tier 2) for many
  sources.
- **Assess**: a 2xx with a large body on a traversal payload means a file was
  read. `/proc/self/environ` exposes the function's environment variables, so
  every secret in them. Source files expose code and anything hard-coded.
- **Fix**: never build file paths from input; map ids to an allowlist of
  files; if a path must be built, resolve it and check that it stays inside
  the base directory; reject `file://`, `php://` and similar wrappers.
- **Recover**: rotate the secrets that were readable.

## SSRF

- **Contain**: block the source; a `deny-pattern` on the parameter carrying
  URLs (`--query-key url --query-regex '169\.254\.|metadata|localhost'`).
- **Assess**: did the server make the request? `reached_sink` with
  `ECONNREFUSED` shows it tried. A 2xx with metadata content means instance
  credentials leaked wherever a metadata service exists (EC2, ECS task
  metadata, GCE). Check which internal services were reachable (databases,
  admin panels, internal APIs) and their logs. Do not fetch the out-of-band
  domains in the payloads.
- **Fix**: an allowlist of destinations; resolve DNS and refuse private,
  loopback, link-local and metadata ranges after resolution (DNS rebinding);
  re-check redirects or disable them; IMDSv2 on AWS.
- **Recover**: rotate cloud credentials and any internal service credentials
  the server could reach.

## Code execution

Command injection, Log4Shell, deserialization, SSTI, known CVEs.

- **Contain**: `block-ip --mode deny --ttl 24h` on every source; pattern
  rules for the payload; the managed `rce` group (tier 2). If a recent deploy
  introduced the flaw: `rollback --deployment <previous dpl_>` (tier 2). If it
  comes from many sources and the site is degrading: `attack-mode --ttl 1h`
  (tier 2).
- **Assess**: with `reached_sink` or `possible_success`, treat it as a
  compromise. The code could read every environment variable, reach the
  database and internal APIs, and write to storage. Look for outbound
  requests to unknown hosts, unusual function durations, new files in blob
  storage, and changes in the Vercel team's Activity log (or the MCP
  `list_user_events`): new tokens, members, integrations, deploy hooks, env
  changes.
- **Fix**: remove the sink: no shell built from input (`execFile` with an
  argument array), no `eval`, JSON instead of native deserialization, no
  user-supplied templates; upgrade the vulnerable dependency.
- **Recover**: rotate every secret the function could read; redeploy from a
  known-good commit; remove any persistence found. Confirmed code execution
  is the point to bring in professional incident response.

## Credential stuffing and account takeover

- **Contain**: `rate-limit --path /api/auth/login --match exact --method POST
  --limit 10 --window 60 --then challenge`, plus a block on the worst sources.
  An `auth-failures` campaign (many sources) needs the route rate limit and a
  per-account limit in code (`checkRateLimit` keyed on the account); per-IP
  blocks will not keep up.
- **Assess**: for `account_takeover`, which accounts logged in from the
  source, what sessions were issued, and what they did next: email, password,
  MFA or payout changes, data exports. App logs keyed by account and IP
  answer this.
- **Fix**: MFA, breached-password checks (Have I Been Pwned's k-anonymity
  range API), the same error for wrong user and wrong password, progressive
  delays or a challenge after failures (hard lockouts let attackers lock real
  users out), login notifications.
- **Recover**: revoke the sessions of the affected accounts, force a password
  reset, undo changes to email, MFA and payout details, tell the account
  owners.

## Floods

- **Contain**: Vercel's system mitigations absorb volumetric attacks. For a
  layer-7 flood on one route: `rate-limit --path <route> --limit <n>`; a
  challenge on the top sources. When many sources hit and the site is
  degrading: `attack-mode --ttl 1h` (tier 2). First check that no API,
  webhook or mobile client depends on the site, since they cannot pass a
  challenge.
- **Assess**: availability (error rate, latency) and cost (function
  invocations, bandwidth, usage alerts). Check whether the flood covered
  another attack in the same window.
- **Fix**: cache expensive pages, cap pagination and GraphQL depth, add
  timeouts, set spend limits.
- **Recover**: let attack mode expire (or end it once traffic is normal), and
  review the bill with the user.

## Scrapers and AI crawlers

Usually a policy question, not an incident, unless it costs money, hurts
availability or collects personal data.

- **Contain**: rate limits on listing and search routes; the `ai_bots` or
  `bot_protection` managed ruleset (tier 2, log mode first). robots.txt is
  only a request.
- **Assess**: what data the pages and APIs expose: personal data, prices,
  content behind a paywall.
- **Fix**: authentication on data APIs, pagination caps, non-sequential ids.

## Bulk data downloads

The `bulk-download` behaviour: one source read more data in a window than
`bulk_bytes`. It can be an export the user asked for, a scraper, or a stolen
account or API key.

- **Contain**: if the reading is not expected, rate-limit the data route,
  challenge or block the source, and have the user revoke the session or key.
- **Assess**: which routes and parameters, whose records, and whether the
  account had the right to each one (a walk through object ids is IDOR). App
  logs keyed by account answer this.
- **Fix**: authorization per object, capped page sizes, per-account quotas on
  list and export routes, non-sequential ids.
- **Recover**: if other people's data left, treat it as a breach
  ([Notification](#notification)).

## Prompt injection against the app's own AI features

When the attacked site has its own chatbot, summarizer or agent.

- **Contain**: rate-limit the AI route and block the source. If the feature
  can take actions (send email, fetch URLs, query data), turn it off with a
  feature flag until it is fixed; that is the user's decision.
- **Assess**: what the app's model can reach. Read its tool-call logs: calls
  with attacker-chosen arguments, URLs fetched (that is SSRF), data in
  rendered links or images (an exfiltration channel), unusual token usage.
- **Fix**: least privilege for the model's tools; treat its output as
  untrusted (never straight into SQL, shell or HTML); confirmation from the
  user for side effects; an allowlist for outbound fetches and rendered
  links; per-user quotas against cost abuse.
- **Recover**: undo the actions it took; rotate any key it could read.

## Campaigns

One technique from many sources.

- Prefer one rule over many blocks: `deny-pattern` on the path, query or user
  agent; a managed group (tier 2); a route rate limit. Block individually only
  the sources with impact.
- JA4 fingerprints survive IP rotation but can match real browsers from the
  same TLS stack: `--ja4` with `--mode log` first, deny only with approval.
- Country or network-wide blocks hit real users and are outside the gateway.
  If the user wants one, they decide and make it themselves.

## Preserving evidence

Do it before acting on the logs; some sources keep data for hours.

1. Export the window: `vercel logs requests --since 24h --limit 10000 --json`, drain files,
   `vercel logs runtime --json`, database and app logs.
2. Copy `.live-defense/audit.jsonl` and snapshot the active firewall config
   (`get_firewall_config`, active version).
3. Hash everything: `sha256sum evidence/* > evidence/SHA256SUMS`.
4. Keep it outside the repo, with access limited. It contains IP addresses
   and possibly personal data.
5. Note the production deployment id at the time (`vercel inspect`) and do
   not delete that deployment.
6. Snapshot attacker artifacts (stored payloads, new accounts) before cleaning
   them up.

## Rotating secrets

1. List what the compromised code could read: the project's environment
   variables for that environment (`vercel env ls production`), files in the
   bundle, connected services.
2. Order by blast radius: cloud credentials, database, payments, session and
   token signing secrets (rotating them logs everyone out, which is
   expected), third-party API keys, webhook secrets.
3. For each: create the new credential at the provider, update the
   environment variable, **redeploy** (on Vercel, changed variables only
   reach new deployments), confirm the new deployment works, then revoke the
   old credential.
4. Check each provider's logs for use of the old credential since the
   incident began.
5. Review the Vercel team: tokens, members, integrations, deploy hooks.

People do the rotation; the agent prepares the list and the order.

## Notification

When personal data may be affected, tell the user immediately. Clocks run
from when the organization becomes aware, not from when the investigation
ends. This is not legal advice; the user's legal counsel or data protection
officer decides.

- **LGPD (Brazil)**: under Resolução CD/ANPD nº 15/2024, the controller
  notifies the ANPD and the affected people within 3 business days when the
  incident may cause relevant risk or damage to them. Every incident is
  recorded and the record kept for at least 5 years, notified or not.
- **GDPR (EU/EEA)**: notify the supervisory authority within 72 hours of
  becoming aware, unless the breach is unlikely to result in a risk (Art. 33);
  tell the people affected without undue delay when the risk is high
  (Art. 34); document every breach (Art. 33(5)).
- Others may apply: contracts with customers, PCI DSS for card data, sector
  rules.

Record in the report who decided, when, and why.

## Communication

- Internally: one channel, one owner, regular updates with what happened,
  what was done, what is next, and when the next update comes.
- Externally: a status page when availability is affected; facts, no
  speculation, no attacker details; legal review before anything that admits
  a breach.

## Closing the incident

- The fix is deployed and verified, with a regression test.
- Containment has expired, or stays with a written reason and a date.
- Secrets are rotated where needed, and affected users told.
- The report is complete and follow-ups have owners and dates.
- Detection is tuned: if `detect.py` missed or misjudged something, add the
  route to `auth_paths`, adjust a threshold, or note the gap in the report.
