import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  assessEmail,
  cleanText,
  decodeMimeWords,
  editDistance,
  hasHidden,
  hasMixedScript,
  parseAddress,
  parseAddressList,
  parseDomain,
  skeleton,
  toUnicodeDomain
} from "../src/guard.js";
import { cases } from "../fixtures/cases.js";

test("parses names and email addresses", () => {
  const a = parseAddress("\"Ada Lovelace\" <ada@acme.org>");
  assert.equal(a.displayName, "Ada Lovelace");
  assert.equal(a.local, "ada");
  assert.equal(a.domain, "acme.org");
  const b = parseAddress("ada@acme.org");
  assert.equal(b.displayName, "");
  assert.equal(b.domain, "acme.org");
});

test("parses address lists, comments, quoted commas, and RFC 2047 words", () => {
  const list = parseAddressList("\"Lovelace, Ada\" <ada@acme.org>, joel@acme.org (Joel)");
  assert.equal(list.length, 2);
  assert.equal(list[0].displayName, "Lovelace, Ada");
  assert.equal(list[0].domain, "acme.org");
  assert.equal(list[1].address, "joel@acme.org");
  assert.equal(list[1].displayName, "");

  assert.equal(decodeMimeWords("=?UTF-8?B?UGF5UGFs?="), "PayPal");
  assert.equal(decodeMimeWords("=?utf-8?Q?Pay=C2=A0Pal?="), "Pay\u00A0Pal");

  const encoded = assessEmail({ from: "=?UTF-8?B?UGF5UGFs?= <service@paypa1.com>" });
  assert.ok(encoded.signals.some((item) => item.id === "identity.display_name_spoof"));
  assert.equal(encoded.bucket, "HIGH");

  const hidden = assessEmail({ from: "=?UTF-8?B?UGF5UuKAi1BhbA==?= <service@paypal-verify.top>" });
  assert.ok(hidden.signals.some((item) => item.id === "identity.hidden_unicode"));
});

test("parses domains and multi-label public suffixes", () => {
  assert.equal(parseDomain("mail.acme.co.uk").registrable, "acme.co.uk");
  assert.equal(parseDomain("acme.co.uk").publicSuffix, "co.uk");
  assert.equal(parseDomain("acme.co.uk").sld, "acme");
  assert.equal(parseDomain("127.0.0.1"), null);
  assert.equal(parseDomain("localhost"), null);
});

test("decodes punycode domains", () => {
  assert.equal(toUnicodeDomain("xn--mcrosoft-thh.com"), "m\u0456crosoft.com");
  assert.equal(parseDomain("xn--l-7sba6dbr.com").isPunycode, true);
});

test("skeleton normalizes homoglyphs and digit swaps", () => {
  assert.equal(skeleton("paypa1"), "paypal");
  assert.equal(skeleton("Pay-Pal"), "paypal");
  assert.equal(skeleton("m\u0456crosoft"), "microsoft");
  assert.equal(editDistance("gooogle", "google", 2), 1);
});

test("detects hidden characters and mixed scripts", () => {
  assert.equal(hasHidden("Pay\u200Bpal"), true);
  assert.equal(hasHidden("PayPal"), false);
  assert.equal(hasMixedScript("m\u0456crosoft"), true);
  assert.equal(hasMixedScript("microsoft"), false);
  assert.equal(cleanText("Pay\u200B\u202Epal"), "Paypal");
});

test("homoglyph lookalike triggers quarantine", () => {
  const result = assessEmail({ from: "PayPal <service@paypa1.com>" });
  assert.equal(result.domainMatch?.technique, "homoglyph");
  assert.equal(result.bucket, "HIGH");
  assert.equal(result.action, "quarantine");
});

test("punycode and mixed-script domains are caught", () => {
  const result = assessEmail({ from: "Microsoft 365 <admin@xn--mcrosoft-thh.com>" });
  const ids = result.signals.map((item) => item.id);
  assert.ok(ids.includes("identity.mixed_script_domain"));
  assert.ok(ids.includes("identity.lookalike_domain"));
  assert.equal(result.bucket, "HIGH");
});

test("covers lookalike techniques", () => {
  assert.equal(assessEmail({ from: "PayPal <a@paypal-verify-account.top>" }).domainMatch?.technique, "brand_keyword");
  assert.equal(assessEmail({ from: "PayPal <a@paypal.com.secure-login.top>" }).domainMatch?.technique, "subdomain_brand");
  assert.equal(assessEmail({ from: "PayPal <a@paypal.co>" }).domainMatch?.technique, "tld_swap");
  assert.equal(assessEmail({ from: "Google <a@gooogle.com>" }).domainMatch?.technique, "typo");
});

test("VIP impersonation fires only outside the VIP domain", () => {
  const options = { ownDomain: "acme.org", vips: [{ name: "Ada Lovelace", domain: "acme.org" }] };
  const spoof = assessEmail({ from: "Ada Lovelace <ada.lovelace@acme-payments.com>" }, options);
  assert.ok(spoof.signals.some((item) => item.id === "identity.vip_impersonation"));
  assert.equal(spoof.bucket, "HIGH");
  const legit = assessEmail({ from: "Ada Lovelace <ada@acme.org>" }, options);
  assert.equal(legit.bucket, "SAFE");
  assert.equal(legit.signals.length, 0);
});

test("external role claims and reply-to mismatch produce signals", () => {
  const role = assessEmail({ from: "Finance Department <billing@random-mail.xyz>" }, { ownDomain: "acme.org" });
  assert.ok(role.signals.some((item) => item.id === "identity.role_impersonation"));
  const reply = assessEmail(
    { from: "Acme Billing <help@acme-billing.com>", replyTo: "collect@evil-payments.top" },
    { ownDomain: "acme.org" }
  );
  assert.ok(reply.signals.some((item) => item.id === "identity.reply_to_mismatch"));
  assert.ok(["SUSPICIOUS", "HIGH"].includes(reply.bucket));

  const replyList = assessEmail(
    { from: "Ada <ada@acme.org>", replyTo: "ada@acme.org, collect@evil-payments.top" },
    { ownDomain: "acme.org" }
  );
  assert.ok(replyList.signals.some((item) => item.id === "identity.reply_to_mismatch"));
});

test("legitimate mail stays safe", () => {
  const internal = assessEmail({ from: "Ada Lovelace <ada@acme.org>" }, { ownDomain: "acme.org" });
  assert.equal(internal.bucket, "SAFE");
  assert.equal(internal.signals.length, 0);
  const paypal = assessEmail({ from: "PayPal <service@paypal.com>" });
  assert.equal(paypal.bucket, "SAFE");
  assert.equal(paypal.signals.length, 0);
});

test("synthetic fixture suite matches expected outcomes and signals", () => {
  for (const sample of cases) {
    const result = assessEmail(sample.message, sample.options ?? {});
    if (sample.label === "legit") {
      assert.ok(
        ["SAFE", "CAUTION"].includes(result.bucket),
        `${sample.id} falsely flagged as ${result.bucket}: ${result.evidence.join(" | ")}`
      );
      continue;
    }
    assert.ok(
      ["SUSPICIOUS", "HIGH"].includes(result.bucket),
      `${sample.id} missed: bucket=${result.bucket} signals=${result.signals.map((item) => item.id).join(",")}`
    );
    const ids = new Set(result.signals.map((item) => item.id));
    for (const expected of sample.expectSignals ?? []) {
      assert.ok(ids.has(expected), `${sample.id} missing signal ${expected}`);
    }
  }
});

test("privacy invariant: core detector makes no network calls and imports nothing", () => {
  const source = readFileSync(new URL("../src/guard.js", import.meta.url), "utf8");
  assert.equal(/\bimport\s/.test(source), false);
  assert.equal(/\brequire\s*\(/.test(source), false);
  for (const forbidden of [
    "fetch(", "XMLHttpRequest", "WebSocket", "EventSource", "sendBeacon",
    "node:http", "node:https", "node:net", "node:dns", "node:child_process"
  ]) {
    assert.equal(source.includes(forbidden), false, `guard.js must not reference ${forbidden}`);
  }

  const originalFetch = globalThis.fetch;
  let networkCalled = false;
  globalThis.fetch = () => {
    networkCalled = true;
    throw new Error("network access attempted");
  };
  try {
    for (const sample of cases) {
      assessEmail(sample.message, sample.options ?? {});
    }
  } finally {
    globalThis.fetch = originalFetch;
  }
  assert.equal(networkCalled, false);
});

test("CLI imports only local modules and package has zero dependencies", () => {
  const cli = readFileSync(new URL("../src/cli.js", import.meta.url), "utf8");
  const imports = [...cli.matchAll(/^\s*import\b[^;\n]*?\bfrom\s+["']([^"']+)["']/gm)].map((match) => match[1]);
  assert.equal(imports.length, 2);
  assert.ok(imports.every((specifier) => specifier.startsWith(".")), `unexpected import: ${imports.join(", ")}`);
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(pkg.dependencies, undefined);
});
