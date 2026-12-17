# Security Policy

## Reporting a vulnerability

If you believe you have found a security vulnerability in InboxGuard itself, please use GitHub's private vulnerability reporting for this repository. Do not open a public issue with exploit details.

Please include:

- the affected version or commit;
- a clear description of the issue and its impact;
- steps to reproduce or a minimal proof of concept;
- any suggested fix or mitigation.

This is a small public-interest project, so response times may vary, but legitimate reports will be acknowledged and handled as quickly as possible.

## Scope

In scope:

- bypasses of the sender-detection logic in `src/guard.js`;
- SMTP protocol, authentication, TLS, recipient-restriction, or header-handling flaws in `src/gateway.js`;
- privacy regressions that introduce network calls or unintended data collection into the core detector.

Out of scope:

- false positives or false negatives in the synthetic benchmark without a concrete impact demonstration;
- issues that require a compromised host, mailbox, DNS server, or TLS private key;
- missing features that are explicitly listed as limitations in the README.

## Deployment guidance

See [`USAGE.txt`](USAGE.txt) and [`USE-CASES.md`](USE-CASES.md) for secure deployment practices, including:

- requiring TLS and AUTH where appropriate;
- restricting recipient domains;
- keeping credentials out of process listings and version control;
- only trusting `Authentication-Results` from a verifying MTA in a controlled mail path.
