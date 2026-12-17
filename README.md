# InboxGuard

**Local-first email impersonation detection for the small organizations that carry the most risk and have the least security budget.**

InboxGuard is an MIT-licensed security toolkit that answers one practical question before someone acts on an email: **is this sender really who they claim to be?**

It catches lookalike domains, homoglyphs, punycode, hidden Unicode, brand and executive impersonation, role impersonation, Reply-To mismatches, forged sender headers, and failed SPF/DKIM/DMARC results reported by a trusted upstream MTA.

The core detector has **zero dependencies, zero imports, and zero network calls**. The optional SMTP gateway is also dependency-free and runs entirely on infrastructure you control.

> **Full setup and command reference:** [`USAGE.txt`](USAGE.txt)  
> **Concrete deployment recipes:** [`USE-CASES.md`](USE-CASES.md)

---

## The problem

Business Email Compromise is not usually a sophisticated exploit. It is a convincing message:

- The "CEO" asks payroll for an urgent wire transfer.
- A "vendor" replies from `billing@marysdesigns.org` with new bank details — but the domain is `marysdesigns-org.com`.
- A "bank" writes from `paypa1.com` using a Cyrillic character that looks like an `i`.
- A supplier email looks legitimate, but `Reply-To` quietly points to `collect@evil-payments.top`.

Large enterprises buy layered email security. Small NGOs, clinics, newsrooms, credit unions, cooperatives, and community groups often run a basic mailbox and rely on staff intuition. A single payment redirection can be catastrophic for them.

InboxGuard gives those teams a transparent, auditable first line of defense that runs on their own laptop or mail server, with no vendor account required.

---

## The use case

**A small clinic receives an urgent email from its bank requesting confirmation of a wire change.**

The message says it is from "Ada Lovelace, Finance Director" and arrives from an address that looks almost right. A staff member is about to reply with account details.

With InboxGuard, the organization can:

1. **Check the reported message in seconds** from the command line or a local JSONL batch.
2. **Put the gateway in front of the mail server** so future messages are scored automatically before delivery.
3. **Tag or reject high-risk mail** and show staff exactly *why* it was flagged — in plain language.
4. **Keep message content local**: the detector only needs `From` and `Reply-To`; the gateway reads headers and relays the body as raw bytes without sending anything to a third party.
5. **Tune protection for their own domain and people** using `--own-domain`, `--vips`, `--trusted`, and recipient restrictions.

Example:

```bash
node src/cli.js \
  --from "Ada Lovelace <ada.lovelace@acme-payments.com>" \
  --own-domain acme.org \
  --vips "Ada Lovelace <ada@acme.org>"
```

```
[HIGH] score=100 action=quarantine confidence=92%
  from: ada.lovelace@acme-payments.com
  - Lookalike sender domain (severity 85, confidence 86%)
      Sender domain "acme-payments.com" combines a trusted name with a service keyword, imitating "acme.org" (your organization).
  - VIP impersonation (severity 95, confidence 90%)
      Display name matches VIP "Ada Lovelace", but the sender domain "acme-payments.com" is not the VIP's domain.
```

More end-to-end scenarios — NGO invoice fraud, executive impersonation, newsroom inbox triage, gateway deployment, and helpdesk batch checks — are in [`USE-CASES.md`](USE-CASES.md).

---

## What it catches

### Sender identity signals (`src/guard.js`)

| Signal id | What it detects |
| --- | --- |
| `identity.lookalike_domain` | Sender domains imitating a brand, trusted partner, or your own domain: homoglyphs, digit swaps, punycode, typo distance, TLD swaps, brand+keyword domains, brand-in-subdomain tricks |
| `identity.display_name_spoof` | Display name claims a known brand while the domain is not an official brand domain |
| `identity.vip_impersonation` | Display name matches a protected person (executive, finance lead) outside their real domain |
| `identity.role_impersonation` | External sender presents as CEO/CFO/Finance/Payroll/IT/HR |
| `identity.reply_to_mismatch` | Any Reply-To domain differs from the From domain |
| `identity.mixed_script_domain` | Domain mixes Latin and non-Latin scripts |
| `identity.hidden_unicode` | Hidden or bidirectional Unicode characters in sender fields |

Every signal carries a severity, a confidence, and a plain-language evidence line. The assessment returns a score, a bucket (`SAFE`, `CAUTION`, `SUSPICIOUS`, `HIGH`), and a suggested action (`allow`, `warn`, `protect`, `quarantine`).

### Gateway hardening signals (`src/gateway.js`)

| Signal id | What it detects |
| --- | --- |
| `identity.ambiguous_headers` | Duplicate `From`, `Reply-To`, or `Return-Path` headers — a parser-differential evasion attempt |
| `identity.envelope_from_mismatch` | SMTP envelope `MAIL FROM` domain does not match the header `From` domain |
| `identity.return_path_mismatch` | `Return-Path` disagrees with the envelope or header sender |
| `authentication.dmarc_fail` | Trusted `Authentication-Results` reports DMARC failure |
| `authentication.spf_fail` / `spf_softfail` / `spf_error` | Trusted `Authentication-Results` reports SPF failure, softfail, or evaluation error |
| `authentication.dkim_fail` / `dkim_error` | Trusted `Authentication-Results` reports DKIM failure or evaluation error |

The gateway also blocks or strips common impersonation tricks:

- Rejects missing or malformed `From` headers and duplicate singleton sender headers with `550`.
- Evaluates **every** address in `From` and `Reply-To`, including RFC 2047 encoded names, comments, and address lists.
- Trusts `Authentication-Results` only from configured `--trusted-authserv-id` values; strips all untrusted ones.
- Strips inbound `Return-Path` and `X-InboxGuard-*` headers so senders cannot forge verdicts or delivery metadata.
- Normalizes bare CR/LF inside `DATA` to CRLF before dot-stuffing to prevent SMTP-smuggling differentials.
- Restricts accepted recipients to your domain by default.

---

## Design principles

1. **Local-first by construction.** The detector is pure logic with no imports and no network APIs; a test fails if any network primitive appears and blocks `fetch` at runtime during the whole fixture suite.
2. **Explainable evidence, not a black box.** Every decision lists the signals that produced it, in words a non-technical staff member can act on.
3. **Minimum data.** No message content, no attachments, no mailbox access. Sender fields in, assessment out. The gateway relays message bodies untouched and only adds opaque verdict headers.
4. **Built for the Global Majority.** The default brand list includes Nigerian banks and fintechs (GTBank, Access Bank, FirstBank, Zenith, UBA, Flutterwave, Paystack, Kuda, Moniepoint, Opay) alongside global brands, because BEC is a daily threat for small organizations there.
5. **Open and auditable.** MIT license, zero dependencies, tests included.

---

## Quickstart

Requires Node.js 18 or newer. No install step, no dependencies.

```bash
node src/cli.js --demo

node src/cli.js --from "PayPal <service@paypa1.com>"

node src/cli.js --from "Ada Lovelace <ada.lovelace@acme-payments.com>" \
  --own-domain acme.org --vips "Ada Lovelace <ada@acme.org>"

echo '{"from":"Microsoft 365 <admin@xn--mcrosoft-thh.com>"}' | node src/cli.js --json

node src/gateway.js --help

node --test test/          # 34 tests, including privacy and SMTP hardening checks
node scripts/benchmark.js  # synthetic evaluation harness
```

### Library API

```js
import { assessEmail } from "./src/guard.js";

const result = assessEmail(
  {
    from: "Ada Lovelace <ada.lovelace@acme-payments.com>",
    replyTo: "collect@evil-payments.top"
  },
  {
    ownDomain: "acme.org",
    trustedDomains: ["marysdesigns.org"],
    vips: [{ name: "Ada Lovelace", domain: "acme.org" }],
    sensitivity: "medium"
  }
);

result.bucket;    // "HIGH" | "SUSPICIOUS" | "CAUTION" | "SAFE"
result.action;    // "quarantine" | "protect" | "warn" | "allow"
result.signals;   // severity + confidence + evidence for each finding
```

---

## SMTP gateway

`src/gateway.js` is a zero-dependency ESMTP inbound gateway that applies the detector to sender headers before relaying accepted mail upstream.

```
Internet / MX
     |
     v
+---------------------------+
| InboxGuard SMTP gateway   |
| TLS 1.2+, AUTH, size cap  |
| duplicate-header checks   |
| trusted Auth-Results      |
+-------------+-------------+
              |
              v
+---------------------------+
| guard.js assessEmail()    |
| pure, local, no I/O       |
+-------------+-------------+
              |
              v
  SAFE / CAUTION / SUSPICIOUS / HIGH
  -> headers + optional subject tag
  -> reject HIGH with --reject-high
  -> relay to upstream SMTP
```

Minimal local test launch:

```bash
node src/gateway.js \
  --listen 127.0.0.1:2525 \
  --relay 127.0.0.1:2526 \
  --own-domain acme.org \
  --trusted "marysdesigns.org,partner.org" \
  --vips "Ada Lovelace <ada@acme.org>" \
  --verbose
```

Production launch (see [`USAGE.txt`](USAGE.txt) for the full checklist):

```bash
export INBOXGUARD_SMTP_USER=relay-client
export INBOXGUARD_SMTP_PASS='secret-from-your-secret-store'
export INBOXGUARD_RELAY_USER=relay-client
export INBOXGUARD_RELAY_PASS='upstream-secret'

node src/gateway.js \
  --listen 0.0.0.0:2525 \
  --tls-cert /etc/inboxguard/fullchain.pem \
  --tls-key /etc/inboxguard/privkey.pem \
  --require-tls \
  --require-auth \
  --auth-file /etc/inboxguard/users.txt \
  --relay mail.internal.example:587 \
  --relay-starttls \
  --relay-ca /etc/ssl/certs/ca-certificates.crt \
  --own-domain acme.org \
  --recipient-domain acme.org \
  --trusted "partner.org,vendor.example" \
  --vips "Ada Lovelace <ada@acme.org>;Joel Okon <joel@acme.org>" \
  --reject-high \
  --max-bytes 10485760 \
  --verbose
```

Accepted mail gets `X-InboxGuard-Verdict` and `X-InboxGuard-Signals` headers. `SUSPICIOUS` and `HIGH` mail also gets an `[InboxGuard:BUCKET]` subject prefix unless `--no-tag-subject` is set. `--reject-high` returns `550` at SMTP time instead of tagging.

> **Authentication-Results trust:** only configure `--trusted-authserv-id` when InboxGuard sits behind an MTA that authenticates mail and stamps or overwrites `Authentication-Results` (for example Postfix with OpenDMARC/OpenDKIM). On a directly internet-facing MX, leave it unset; all incoming `Authentication-Results` headers are then stripped and SPF/DKIM/DMARC policy must be enforced by your upstream MTA.

Prefer env variables or `--auth-file` over command-line passwords so secrets do not appear in process listings.

---

## Deployment modes

| Mode | Best for | Entry point |
| --- | --- | --- |
| CLI / JSONL checker | Staff checking a reported email; helpdesk triage; CI checks | `src/cli.js` |
| Library | Integrating into ticketing, intake forms, or internal tools | `assessEmail()` in `src/guard.js` |
| Inline SMTP gateway | Automatically scoring and tagging mail before the mailbox MTA | `src/gateway.js` |
| Behind a verifying MTA | Adding DMARC/SPF/DKIM failure policy and identity checks on top of authenticated mail | `src/gateway.js` + `--trusted-authserv-id` |

Detailed recipes are in [`USE-CASES.md`](USE-CASES.md).

---

## Evaluation (synthetic, reproducible)

`node scripts/benchmark.js` runs 22 hand-written synthetic cases (13 spoof, 9 legit) covering every signal and technique above:

- Precision 1.000, Recall 1.000, F1 1.000, Accuracy 1.000 on the synthetic set.
- `tp=13 fp=0 fn=0 tn=9`

This is a small self-authored harness, **not a field measurement**. The next step (a fellowship deliverable) is a larger, public, versioned benchmark built from synthetic templates plus a consented, human-labelled corpus, with false-positive rates reported per signal and per organization type. We publish the failures too.

InboxGuard is a warning layer, not a replacement for SPF/DKIM/DMARC enforcement, endpoint protection, MFA, payment-change verification procedures, or staff training. It does not analyse message bodies, attachments, URLs, or mailbox history, and it does not perform DNS lookups for SPF/DKIM/DMARC itself.

---

## Repository layout

```
src/guard.js             zero-dependency detector (no imports, no I/O)
src/cli.js               command-line interface and JSONL stream mode
src/gateway.js           SMTP inbound gateway and upstream relay
fixtures/cases.js        labelled synthetic cases with expected signals
test/guard.test.js       unit, fixture, and privacy-invariant tests
test/gateway.test.js     SMTP parsing, TLS, auth, relay, and hardening tests
scripts/benchmark.js     reproducible synthetic evaluation
docs/                    cooperative signal exchange design
USAGE.txt                complete usage and deployment guide
USE-CASES.md             concrete real-world deployment and triage recipes
SECURITY.md              vulnerability reporting policy
.github/workflows/ci.yml Node 18/20/22 test and benchmark CI
```

---

## Roadmap (the fellowship project)

InboxGuard is the starting artifact for a 12-month public-interest Fellowship project: a **local-first BEC defense cooperative for small organizations**.

- **Quarters 1–2 — Harden the core.** Header-aware checks, false-positive controls, localization, and a larger public benchmark with per-signal error rates. *(Production gateway hardening and trusted Authentication-Results handling are now in place.)*
- **Quarters 2–3 — Make it deployable.** Thin local-only integrations for the clients small orgs actually use, with a one-page setup guide and a pilot with small organizations (target: 3 partner orgs, documented deployment evidence).
- **Quarters 3–4 — Cooperative signal exchange (design in [`docs/cooperative-design.md`](docs/cooperative-design.md)).** An opt-in, privacy-preserving protocol that lets small orgs warn each other about new attack patterns without sharing addresses, domains, or message content.
- **Quarter 4 — Open evaluation + published lessons.** Reproducible benchmark, adoption playbook, and a public report on what worked and what did not.

---

## Contributing

Issues and pull requests are welcome. Please:

- Run `node --test test/` and `node scripts/benchmark.js` before opening a PR.
- Keep the project zero-dependency and keep `src/guard.js` free of imports, I/O, and network calls.
- Add a regression test for every new detection rule or SMTP behaviour change.
- Avoid claims that a rule is field-validated unless it has been measured on a labelled corpus.

For security vulnerabilities in InboxGuard itself, please use GitHub's private vulnerability reporting rather than opening a public issue.

---

## License

MIT — see [`LICENSE`](LICENSE).
