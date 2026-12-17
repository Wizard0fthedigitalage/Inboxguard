#!/usr/bin/env node
import { assessEmail } from "./guard.js";
import { cases } from "../fixtures/cases.js";

const args = process.argv.slice(2);

function flag(name) {
  const index = args.indexOf(name);
  return index >= 0 ? args[index + 1] : undefined;
}

function printText(result) {
  const conf = Math.round(result.confidence * 100);
  const lines = [`[${result.bucket}] score=${result.score} action=${result.action} confidence=${conf}%`];
  lines.push(`  from: ${result.sender || "(none)"}`);
  if (!result.signals.length) {
    lines.push("  no impersonation signals");
  } else {
    for (const signal of result.signals) {
      lines.push(`  - ${signal.title} (severity ${signal.severity}, confidence ${Math.round(signal.confidence * 100)}%)`);
      lines.push(`      ${signal.evidence}`);
    }
  }
  return lines.join("\n");
}

function run(message, options) {
  const result = assessEmail(message, options);
  if (args.includes("--json")) console.log(JSON.stringify(result, null, 2));
  else console.log(printText(result));
}

function usage() {
  console.log(`inboxguard — local-first email impersonation checks (no network)

Usage:
  node src/cli.js --demo
  node src/cli.js --from "PayPal <service@paypa1.com>" [--reply-to "x@y.com"] [--own-domain acme.org] [--trusted "acme.org,paypal.com"] [--vips "Ada Lovelace <ada@acme.org>"] [--json]

  cat messages.jsonl | node src/cli.js [--json]

Each JSONL line: {"from":"...","replyTo":"...","ownDomain":"...","trustedDomains":[],"vips":[]}`);
}

if (args.includes("--help") || args.includes("-h")) {
  usage();
} else if (args.includes("--demo")) {
  for (const item of [...cases.slice(0, 3), ...cases.slice(9, 13)]) run(item.message, item.options ?? {});
} else if (flag("--from")) {
  const message = { from: flag("--from") };
  if (flag("--reply-to")) message.replyTo = flag("--reply-to");
  const options = {
    ownDomain: flag("--own-domain"),
    trustedDomains: (flag("--trusted") ?? "").split(",").map((s) => s.trim()).filter(Boolean),
    vips: flag("--vips") ? [flag("--vips")] : [],
    sensitivity: flag("--sensitivity")
  };
  run(message, options);
} else if (!process.stdin.isTTY) {
  const chunks = [];
  process.stdin.setEncoding("utf8");
  process.stdin.on("data", (chunk) => chunks.push(chunk));
  process.stdin.on("end", () => {
    for (const line of chunks.join("").split("\n")) {
      if (!line.trim()) continue;
      let input;
      try {
        input = JSON.parse(line);
      } catch {
        console.error(`skipping invalid JSON line: ${line.slice(0, 80)}`);
        continue;
      }
      const message = { from: input.from, replyTo: input.replyTo };
      const options = {
        ownDomain: input.ownDomain,
        trustedDomains: input.trustedDomains ?? [],
        vips: input.vips ?? [],
        sensitivity: input.sensitivity
      };
      run(message, options);
    }
  });
} else {
  usage();
}
