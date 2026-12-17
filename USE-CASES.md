# InboxGuard Use Cases

InboxGuard is designed for small organizations that need practical BEC protection without a security operations team or a third-party data processor. Below are concrete ways to deploy it.

For complete command and flag reference, see [`USAGE.txt`](USAGE.txt).

---

## Use case 1: NGO finance team and a fake vendor bank-change request

### Scenario

A small NGO's finance inbox receives an email that appears to come from a long-standing design vendor. The message asks to update bank details before an invoice is paid. The display name is correct, the tone is familiar, and the domain is *almost* right: `marysdesigns.org` has been replaced with `marys-designs.org`.

The finance officer wants an independent check before changing any payment details.

### Setup

No installation is needed beyond Node.js 18+.

```bash
cd inboxguard

node src/cli.js \
  --from "Mary Johnson <billing@marys-designs.org>" \
  --reply-to "mary.johnson@mary-designs-support.top" \
  --own-domain acme.org \
  --trusted "marysdesigns.org" \
  --sensitivity medium
```

Or pass the reported message as JSON:

```bash
echo '{"from":"Mary Johnson <billing@marys-designs.org>","replyTo":"mary.johnson@mary-designs-support.top","ownDomain":"acme.org","trustedDomains":["marysdesigns.org"]}' \
  | node src/cli.js --json
```

### Expected result

InboxGuard flags the lookalike domain and the Reply-To mismatch. The assessment lands in `SUSPICIOUS` or `HIGH`, with evidence explaining that the sender domain imitates the trusted vendor and that the Reply-To domain differs from the From domain.

### Response workflow

1. Do not reply to the message or use any phone number or bank details from it.
2. Contact the vendor using a previously known phone number or email address.
3. Report the message to the mail administrator.
4. If this pattern is recurring, deploy the SMTP gateway (Use case 4) so future messages are tagged automatically.

### Why this matters

A small NGO can lose an entire programme budget to one fake invoice. InboxGuard is fast enough to fit into a "verify before paying" procedure without requiring a SIEM or threat-intel subscription.

---

## Use case 2: Executive impersonation ("urgent wire transfer from the CEO")

### Scenario

The executive director is travelling. A staff member receives an email that appears to be from the director asking for an urgent, confidential payment or gift-card purchase. The attacker uses a free webmail account or a lookalike domain and may set `Reply-To` to a different address.

### Setup

Protect the real people by name and domain using `--vips`:

```bash
node src/cli.js \
  --from "Ada Lovelace <ada.lovelace@acme-payments.com>" \
  --own-domain acme.org \
  --vips "Ada Lovelace <ada@acme.org>;Joel Okon <joel@acme.org>" \
  --trusted "partner.org"
```

For batch checking of messages exported by a helpdesk or mail administrator:

```bash
cat reported-messages.jsonl | node src/cli.js --json > assessments.jsonl
```

Each line of `reported-messages.jsonl` can include its own context:

```json
{"from":"Ada Lovelace <ada.lovelace@acme-payments.com>","ownDomain":"acme.org","vips":["Ada Lovelace <ada@acme.org>"]}
```

### Expected result

- Display name matches the protected VIP, but the domain is not the VIP's domain → `identity.vip_impersonation` and `identity.lookalike_domain`.
- External sender claiming a role such as Finance, CEO, Payroll, or IT → `identity.role_impersonation`.
- Reply-To points somewhere unexpected → `identity.reply_to_mismatch`.
- `HIGH` results are suitable for quarantine or a hard "do not act" warning.

### Response workflow

1. Confirm with the executive by phone or in person using a known number.
2. Never trust contact details supplied by the suspicious email itself.
3. If the gateway is deployed with `--vips` and `--reject-high`, these messages can be rejected at SMTP time; otherwise they are tagged `[InboxGuard:HIGH]`.

---

## Use case 3: Small newsroom or community group triaging inbound pitches

### Scenario

A newsroom publishes a tip line. Volunteers and journalists receive pitches from unfamiliar domains. Most are legitimate, but some are impersonating known organizations, using homoglyphs or punycode, or forging a Reply-To address.

The team does not want a heavy enterprise email security product, and they do not want message contents sent to a cloud service.

### Setup

Use the SMTP gateway inline with the mail server, tagging suspicious mail rather than rejecting it:

```bash
node src/gateway.js \
  --listen 127.0.0.1:2525 \
  --relay 127.0.0.1:2526 \
  --own-domain newsroom.example \
  --trusted "known-partner.org" \
  --sensitivity low \
  --verbose
```

`--sensitivity low` keeps the bar for `SUSPICIOUS`/`HIGH` higher, reducing noise for a team that receives a wide variety of legitimate external mail. Every message still receives `X-InboxGuard-Verdict` and `X-InboxGuard-Signals` headers so a mail rule or inbox filter can surface warnings without blocking delivery.

### Expected result

- Official mail from configured brands or trusted partners remains `SAFE`.
- Homoglyph, punycode, mixed-script, brand-impersonation, and Reply-To mismatches are tagged with a plain-language subject prefix and headers.
- Message bodies and attachments are relayed as raw bytes; InboxGuard does not send content anywhere.

### Response workflow

1. Journalists see `[InboxGuard:SUSPICIOUS]` or `[InboxGuard:HIGH]` on risky messages.
2. Before clicking links or replying, they verify the sender through an independent channel.
3. If the team reports false positives, review the evidence lines and tune `--trusted`, `--sensitivity`, or the brand/VIP configuration.

### Why this matters

Newsroom and community inboxes are high-trust entry points. A small amount of visible sender verification prevents credential phishing and impersonation without requiring a dedicated security analyst.

---

## Use case 4: Deploy InboxGuard as an inbound SMTP gateway in front of an existing mail server

### Scenario

An organization already has a mailbox server (Postfix, Exchange, Zimbra, Mailcow, etc.) and wants InboxGuard to inspect every inbound message before delivery.

### Architecture

```
Internet
   |
   v
InboxGuard gateway  (SMTP/STARTTLS, optional AUTH, recipient allowlist)
   |
   v
Existing mailbox MTA  (receives only from InboxGuard)
```

If you also want SPF/DKIM/DMARC failure policy, place a verifying MTA in front of InboxGuard:

```
Internet -> verifying MTA (adds Authentication-Results) -> InboxGuard -> mailbox MTA
```

### Setup

1. Generate or obtain TLS certificates for the gateway hostname.
2. Create an inbound auth file if required by your mail flow:

```text
relay-client:use-a-long-random-secret
```

3. Start the gateway:

```bash
export INBOXGUARD_RELAY_USER=relay-client
export INBOXGUARD_RELAY_PASS='upstream-secret-from-secret-store'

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
  --trusted "marysdesigns.org,partner.org" \
  --vips "Ada Lovelace <ada@acme.org>;Joel Okon <joel@acme.org>" \
  --reject-high \
  --max-bytes 10485760 \
  --max-connections 500 \
  --verbose
```

4. Point your MX or upstream submission path at the gateway and restrict the mailbox MTA so it only accepts mail from the InboxGuard host.

### What is enforced

- STARTTLS or implicit TLS is required before `MAIL FROM` when `--require-tls` is set.
- AUTH is required before `MAIL FROM` when `--require-auth` is set.
- Recipients outside `--own-domain` / `--recipient-domain` are rejected with `550 5.7.1 relay access denied`.
- Duplicate `From` / `Reply-To` / `Return-Path` headers and missing/malformed `From` headers are rejected with `550 5.6.0`.
- Oversized messages are rejected with `552`.
- HIGH-risk messages are rejected with `550` when `--reject-high` is set; otherwise they are tagged.
- Temporary upstream failures return `451` so the sender retries.
- Untrusted `Authentication-Results`, inbound `Return-Path`, and forged `X-InboxGuard-*` headers are stripped.

### Adding SPF/DKIM/DMARC policy

If a trusted verifying MTA adds `Authentication-Results` before InboxGuard, configure its authserv-id:

```bash
--trusted-authserv-id mx.acme.org --require-dmarc-pass
```

Do **not** enable these flags on a directly internet-facing gateway that does not have a trusted verifying MTA behind or in front of it: InboxGuard cannot distinguish a forged `Authentication-Results` header from a real one unless the header is known to come from your trusted mail path.

---

## Use case 5: Helpdesk or mail administrator batch triage

### Scenario

A staff member forwards a suspicious email to IT. The administrator wants to check a batch of reported senders and keep a local record of the evidence without uploading messages to a SaaS service.

### Setup

Export sender metadata to JSONL (one JSON object per line), then run:

```bash
cat reports.jsonl | node src/cli.js --json > triage-results.jsonl
```

Example input:

```json
{"from":"PayPal <service@paypa1.com>","ownDomain":"acme.org"}
{"from":"Mary Johnson <billing@marys-designs.org>","ownDomain":"acme.org","trustedDomains":["marysdesigns.org"]}
{"from":"Ada Lovelace <ada@acme.org>","ownDomain":"acme.org","vips":["Ada Lovelace <ada@acme.org>"]}
```

### Expected result

- One JSON assessment per input line.
- Each assessment includes `bucket`, `action`, `score`, `confidence`, `signals`, `evidence`, and sender metadata.
- Safe internal mail stays `SAFE`; impersonation attempts produce specific signal ids and evidence strings.

### Response workflow

1. Triage `HIGH` and `SUSPICIOUS` items first.
2. Use the evidence lines in staff guidance or incident notes.
3. Add recurring impersonated vendors or executives to `--trusted` or `--vips`.
4. Keep the input and output files local; do not upload message bodies or attachments to external services.

---

## Use case 6: A cooperative of small organizations (future design)

The long-term fellowship goal is a privacy-preserving cooperative in which small organizations can warn each other about new attack patterns without sharing addresses, domains, or message content.

The proposed signal-exchange design is documented in [`docs/cooperative-design.md`](docs/cooperative-design.md). Today, InboxGuard works fully standalone and local-first; the cooperative layer is a roadmap item, not a requirement for using the toolkit.

---

## Deployment checklist

- [ ] Run `node --test test/` and `node scripts/benchmark.js`.
- [ ] Set `--own-domain` and `--trusted` for your organization.
- [ ] Add executives and finance contacts to `--vips`.
- [ ] Configure TLS certificates and `--require-tls`.
- [ ] If accepting mail from other servers, configure AUTH via env vars or `--auth-file` and enable `--require-auth`.
- [ ] Keep recipients restricted to your domain (`--recipient-domain`) unless your upstream relay enforces recipients.
- [ ] Decide whether to tag (`--reject-high` off) or reject high-risk messages.
- [ ] Place the gateway behind a trusted verifying MTA before enabling `--trusted-authserv-id` / `--require-dmarc-pass`.
- [ ] Restrict the mailbox MTA so it only accepts mail from the InboxGuard host.
- [ ] Monitor `--verbose` events and tune rules for false positives.
- [ ] Keep keys, auth files, and environment secrets out of version control.

---

## When not to use InboxGuard

InboxGuard is intentionally narrow. It is **not**:

- an antivirus or attachment sandbox;
- a URL reputation or link-click scanner;
- a full DMARC/SPF/DKIM verifier that performs DNS lookups;
- a replacement for MFA, endpoint protection, email provider protections, or payment-change verification procedures;
- a field-validated statistical model. The current evaluation is a small synthetic benchmark.

Use InboxGuard as a transparent, local warning layer and pair it with solid operational controls.
