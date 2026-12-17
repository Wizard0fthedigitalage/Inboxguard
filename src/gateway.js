#!/usr/bin/env node
import crypto from "node:crypto";
import { readFileSync } from "node:fs";
import net from "node:net";
import tls from "node:tls";
import { pathToFileURL } from "node:url";
import {
  assessEmail,
  parseAddressList,
  parseDomain,
  scoreSignals
} from "./guard.js";

const CRLF = Buffer.from("\r\n");
const CRLFCRLF = Buffer.from("\r\n\r\n");
const LFLF = Buffer.from("\n\n");

function parseHeaderEntriesFromHead(headText) {
  const entries = [];
  let current = null;
  for (const line of String(headText ?? "").split("\r\n")) {
    if (/^[ \t]/.test(line) && current && current.name) {
      current.lines.push(line);
      current.value += ` ${line.trim()}`;
      continue;
    }
    const idx = line.indexOf(":");
    const rawName = idx > 0 ? line.slice(0, idx) : "";
    if (idx > 0 && /^[!-9;-~]+$/.test(rawName)) {
      current = {
        name: rawName.toLowerCase(),
        rawName,
        value: line.slice(idx + 1).trim(),
        lines: [line]
      };
      entries.push(current);
    } else {
      current = null;
      entries.push({ name: null, rawName: null, value: null, lines: [line] });
    }
  }
  return entries;
}

export function parseHeaderEntries(rawMessage) {
  const text = String(rawMessage ?? "").replace(/\r?\n/g, "\r\n");
  const crlfEnd = text.indexOf("\r\n\r\n");
  const head = crlfEnd >= 0 ? text.slice(0, crlfEnd) : text;
  return parseHeaderEntriesFromHead(head);
}

export function parseHeaders(rawMessage) {
  const headers = {};
  for (const entry of parseHeaderEntries(rawMessage)) {
    if (!entry.name || entry.name in headers) continue;
    headers[entry.name] = entry.value;
  }
  return headers;
}

function makeGatewaySignal(id, title, category, severity, confidence, evidence, data = {}) {
  return {
    id,
    category,
    severity,
    confidence,
    title,
    evidence: evidence.length > 240 ? `${evidence.slice(0, 237)}...` : evidence,
    data,
    source: "gateway"
  };
}

function bucketRank(bucket) {
  return bucket === "HIGH" ? 3 : bucket === "SUSPICIOUS" ? 2 : bucket === "CAUTION" ? 1 : 0;
}

function canonicalAddress(parsed) {
  if (!parsed || !parsed.address || !parsed.local || !parsed.domain) return null;
  return parsed.displayName ? `${parsed.displayName} <${parsed.address}>` : parsed.address;
}

function collectAddresses(entries) {
  const results = [];
  const seen = new Set();
  for (const entry of entries) {
    for (const parsed of parseAddressList(entry.value)) {
      const canonical = canonicalAddress(parsed);
      if (!canonical) continue;
      const key = canonical.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      results.push({ parsed, canonical });
    }
  }
  return results;
}

function sensitiveDomainSet(config) {
  const domains = new Set();
  const add = (value) => {
    const parsed = typeof value === "string" ? parseDomain(value) : value;
    if (parsed) domains.add(parsed.registrable);
  };
  add(config.ownDomain);
  for (const domain of config.trustedDomains ?? []) add(domain);
  for (const vip of config.vips ?? []) {
    if (typeof vip === "string") {
      const parsed = parseAddressList(vip)[0];
      if (parsed) add(parsed.domain);
    } else if (vip && typeof vip === "object") {
      add(vip.domain);
    }
  }
  return domains;
}

function stripNestedComments(value = "") {
  let out = "";
  let quoted = false;
  let escaped = false;
  let depth = 0;
  for (const ch of String(value ?? "")) {
    if (depth > 0) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === "(") depth += 1;
      else if (ch === ")") depth -= 1;
      continue;
    }
    if (quoted) {
      out += ch;
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === "\"") quoted = false;
      continue;
    }
    if (ch === "\"") {
      quoted = true;
      out += ch;
    } else if (ch === "(") {
      depth = 1;
    } else {
      out += ch;
    }
  }
  return out;
}

function splitAuthSegments(value = "") {
  const parts = [];
  let start = 0;
  let quoted = false;
  let escaped = false;
  for (let i = 0; i < value.length; i += 1) {
    const ch = value[i];
    if (quoted) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === "\"") quoted = false;
    } else if (ch === "\"") {
      quoted = true;
    } else if (ch === ";") {
      parts.push(value.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(value.slice(start));
  return parts;
}

function summarizeAuthResults(results, method) {
  const has = (value) => results.includes(value);
  if (method === "dmarc") {
    if (has("fail")) return "fail";
    if (has("permerror") || has("temperror")) return "error";
    if (has("pass")) return "pass";
    if (has("none")) return "none";
    return null;
  }
  if (method === "spf") {
    if (has("fail")) return "fail";
    if (has("softfail")) return "softfail";
    if (has("permerror") || has("temperror")) return "error";
    if (has("neutral")) return "neutral";
    if (has("pass")) return "pass";
    if (has("none")) return "none";
    return null;
  }
  if (has("pass")) return "pass";
  if (has("fail")) return "fail";
  if (has("permerror") || has("temperror")) return "error";
  if (has("none")) return "none";
  return null;
}

function evaluateAuthenticationResults(entries, trustedAuthservIds = []) {
  const trusted = new Set(
    (trustedAuthservIds ?? []).map((id) => String(id).trim().toLowerCase()).filter(Boolean)
  );
  const trustedEntries = new Set();
  const results = { spf: [], dkim: [], dmarc: [] };
  for (const entry of entries) {
    if (entry.name !== "authentication-results") continue;
    const cleaned = stripNestedComments(entry.value).trim();
    const segments = splitAuthSegments(cleaned);
    const authserv = (segments.shift() ?? "").trim();
    const authservToken = authserv.split(/\s+/)[0]?.toLowerCase() ?? "";
    const isTrusted = trusted.size > 0 && (
      trusted.has(authserv.toLowerCase()) || trusted.has(authservToken)
    );
    if (!isTrusted) continue;
    trustedEntries.add(entry);
    for (const segment of segments) {
      const match = segment.trim().match(/^(spf|dkim|dmarc)\s*=\s*([a-z][a-z0-9_-]*)/i);
      if (!match) continue;
      const method = match[1].toLowerCase();
      const result = match[2].toLowerCase();
      if (method in results) results[method].push(result);
    }
  }
  return {
    trustedEntries,
    trustedFound: trustedEntries.size > 0,
    results,
    spf: summarizeAuthResults(results.spf, "spf"),
    dkim: summarizeAuthResults(results.dkim, "dkim"),
    dmarc: summarizeAuthResults(results.dmarc, "dmarc")
  };
}

function splitMessageBuffer(buffer) {
  let idx = buffer.indexOf(CRLFCRLF);
  let sepLength = 4;
  if (idx < 0) {
    idx = buffer.indexOf(LFLF);
    sepLength = 2;
  }
  if (idx < 0) return { head: buffer.toString("utf8"), body: Buffer.alloc(0) };
  const head = buffer.subarray(0, idx).toString("utf8").replace(/\r?\n/g, "\r\n");
  return { head, body: buffer.subarray(idx + sepLength) };
}

function mergeSignals(signals) {
  const byKey = new Map();
  for (const signal of signals) {
    const key = `${signal.id}|${JSON.stringify(signal.data ?? {})}`;
    const existing = byKey.get(key);
    if (
      !existing ||
      signal.severity > existing.severity ||
      (signal.severity === existing.severity && signal.confidence > existing.confidence)
    ) {
      byKey.set(key, signal);
    }
  }
  return [...byKey.values()];
}

function processMessageInternal(inputBuffer, options = {}, envelope = null) {
  const config = {
    rejectHigh: false,
    tagSubject: true,
    rejectAmbiguousHeaders: true,
    allowMissingFrom: false,
    requireAuthenticationResults: false,
    requireDmarcPass: false,
    trustedAuthservIds: [],
    sensitivity: "medium",
    ...options
  };
  const { head, body } = splitMessageBuffer(inputBuffer);
  const entries = parseHeaderEntriesFromHead(head);
  const fromEntries = entries.filter((entry) => entry.name === "from");
  const replyEntries = entries.filter((entry) => entry.name === "reply-to");
  const returnPathEntries = entries.filter((entry) => entry.name === "return-path");

  const fromCandidates = collectAddresses(fromEntries);
  const replyCandidates = collectAddresses(replyEntries);
  if ((!fromCandidates.length && !config.allowMissingFrom) || (!fromEntries.length && !config.allowMissingFrom)) {
    const assessment = assessEmail(
      { from: fromEntries[0]?.value ?? "" },
      config
    );
    return {
      decision: "reject",
      action: "reject",
      assessment,
      message: null,
      reason: !fromEntries.length ? "missing-from" : "malformed-from"
    };
  }
  if (fromCandidates.length > 50 || replyCandidates.length > 50) {
    const assessment = assessEmail({ from: fromCandidates[0]?.canonical ?? "" }, config);
    return { decision: "reject", action: "reject", assessment, message: null, reason: "too-many-addresses" };
  }

  const fromValues = fromCandidates.length
    ? fromCandidates.map((item) => item.canonical)
    : [""];
  const replyValues = replyCandidates.length
    ? replyCandidates.map((item) => item.canonical)
    : [null];
  if (fromValues.length * replyValues.length > 200) {
    const assessment = assessEmail({ from: fromValues[0] }, config);
    return { decision: "reject", action: "reject", assessment, message: null, reason: "too-many-addresses" };
  }

  const assessments = [];
  for (const from of fromValues) {
    for (const replyTo of replyValues) {
      const message = replyTo ? { from, replyTo } : { from };
      assessments.push(assessEmail(message, config));
    }
  }
  const primary = assessments.slice().sort((a, b) => (
    bucketRank(b.bucket) - bucketRank(a.bucket) ||
    b.score - a.score ||
    (b.signals[0]?.severity ?? 0) - (a.signals[0]?.severity ?? 0)
  ))[0] ?? assessEmail({ from: fromValues[0] }, config);

  const gatewaySignals = [];
  const headerDomains = fromCandidates
    .map((item) => parseDomain(item.parsed.domain))
    .filter(Boolean);
  const sensitiveDomains = sensitiveDomainSet(config);

  const ambiguousHeaders = [];
  if (fromEntries.length > 1) ambiguousHeaders.push("From");
  if (replyEntries.length > 1) ambiguousHeaders.push("Reply-To");
  if (returnPathEntries.length > 1) ambiguousHeaders.push("Return-Path");
  if (ambiguousHeaders.length) {
    gatewaySignals.push(makeGatewaySignal(
      "identity.ambiguous_headers",
      "Duplicate sender headers",
      "transport",
      85,
      0.95,
      `Message contains duplicate ${ambiguousHeaders.join(", ")} header fields; different mail clients may interpret them differently.`,
      { headers: ambiguousHeaders }
    ));
  }

  const envelopeValue = envelope?.mailFrom ?? options.envelope?.mailFrom ?? "";
  const envelopeAddress = parseAddressList(String(envelopeValue ?? ""))[0];
  const envelopeDomain = envelopeAddress?.address ? parseDomain(envelopeAddress.domain) : null;
  if (envelopeDomain && headerDomains.length && !headerDomains.some((domain) => domain.registrable === envelopeDomain.registrable)) {
    const sensitive = headerDomains.some((domain) => sensitiveDomains.has(domain.registrable));
    gatewaySignals.push(makeGatewaySignal(
      "identity.envelope_from_mismatch",
      "Envelope sender mismatch",
      "transport",
      75,
      0.8,
      `Envelope sender domain "${envelopeDomain.ascii}" does not match the header From domain "${headerDomains[0].ascii}".`,
      { envelopeDomain: envelopeDomain.ascii, headerDomains: headerDomains.map((domain) => domain.ascii) }
    ));
    if (!sensitive) {
      gatewaySignals[gatewaySignals.length - 1].severity = 50;
      gatewaySignals[gatewaySignals.length - 1].confidence = 0.55;
    }
  }

  const returnPathCandidates = collectAddresses(returnPathEntries);
  const returnPathDomains = [];
  for (const item of returnPathCandidates) {
    const parsed = parseDomain(item.parsed.domain);
    if (parsed && !returnPathDomains.some((domain) => domain.registrable === parsed.registrable)) {
      returnPathDomains.push(parsed);
    }
  }
  for (const returnPathDomain of returnPathDomains) {
    let mismatch = false;
    if (envelopeDomain) {
      mismatch = returnPathDomain.registrable !== envelopeDomain.registrable;
    } else if (headerDomains.length) {
      mismatch = !headerDomains.some((domain) => domain.registrable === returnPathDomain.registrable);
    }
    if (!mismatch) continue;
    const sensitive = headerDomains.some((domain) => sensitiveDomains.has(domain.registrable));
    gatewaySignals.push(makeGatewaySignal(
      "identity.return_path_mismatch",
      "Return-Path mismatch",
      "transport",
      sensitive ? 70 : 50,
      sensitive ? 0.75 : 0.55,
      `Return-Path domain "${returnPathDomain.ascii}" does not match the envelope or header sender domain.`,
      { returnPathDomain: returnPathDomain.ascii, envelopeDomain: envelopeDomain?.ascii ?? null }
    ));
  }

  const auth = evaluateAuthenticationResults(entries, config.trustedAuthservIds);
  if (auth.dmarc === "fail") {
    gatewaySignals.push(makeGatewaySignal(
      "authentication.dmarc_fail",
      "DMARC authentication failed",
      "authentication",
      90,
      0.9,
      "A trusted Authentication-Results header reports DMARC failure for this message.",
      { dmarc: auth.results.dmarc, spf: auth.results.spf, dkim: auth.results.dkim }
    ));
  } else if (auth.dmarc !== "pass") {
    if (auth.spf === "fail") {
      gatewaySignals.push(makeGatewaySignal(
        "authentication.spf_fail",
        "SPF authentication failed",
        "authentication",
        80,
        0.85,
        "A trusted Authentication-Results header reports SPF failure for this message.",
        { spf: auth.results.spf }
      ));
    } else if (auth.spf === "softfail") {
      gatewaySignals.push(makeGatewaySignal(
        "authentication.spf_softfail",
        "SPF softfail",
        "authentication",
        50,
        0.65,
        "A trusted Authentication-Results header reports SPF softfail for this message.",
        { spf: auth.results.spf }
      ));
    } else if (auth.spf === "error") {
      gatewaySignals.push(makeGatewaySignal(
        "authentication.spf_error",
        "SPF evaluation error",
        "authentication",
        45,
        0.55,
        "A trusted Authentication-Results header reports an SPF evaluation error.",
        { spf: auth.results.spf }
      ));
    }
    if (auth.dkim === "fail") {
      gatewaySignals.push(makeGatewaySignal(
        "authentication.dkim_fail",
        "DKIM authentication failed",
        "authentication",
        75,
        0.8,
        "A trusted Authentication-Results header reports DKIM failure for this message.",
        { dkim: auth.results.dkim }
      ));
    } else if (auth.dkim === "error") {
      gatewaySignals.push(makeGatewaySignal(
        "authentication.dkim_error",
        "DKIM evaluation error",
        "authentication",
        45,
        0.55,
        "A trusted Authentication-Results header reports a DKIM evaluation error.",
        { dkim: auth.results.dkim }
      ));
    }
  }

  const allSignals = mergeSignals([
    ...assessments.flatMap((assessment) => assessment.signals),
    ...gatewaySignals
  ]);
  let assessment = primary;
  if (assessments.length > 1 || gatewaySignals.length > 0) {
    const rescored = scoreSignals(allSignals, { sensitivity: config.sensitivity });
    assessment = {
      ...primary,
      ...rescored,
      sender: primary.sender,
      senderDomain: primary.senderDomain,
      matchedVip: primary.matchedVip,
      matchedBrand: primary.matchedBrand,
      domainMatch: primary.domainMatch
    };
  }

  let policyReason = null;
  if (ambiguousHeaders.length && config.rejectAmbiguousHeaders) policyReason = "ambiguous-headers";
  if (!policyReason && config.requireAuthenticationResults && !auth.trustedFound) {
    policyReason = "authentication-results-required";
  }
  if (!policyReason && config.requireDmarcPass && auth.dmarc !== "pass") {
    policyReason = "dmarc-pass-required";
  }
  if (!policyReason && config.rejectHigh && assessment.bucket === "HIGH") policyReason = "high-risk";
  if (policyReason) {
    return { decision: "reject", action: "reject", assessment, message: null, reason: policyReason };
  }

  const filteredEntries = entries.filter((entry) => {
    if (!entry.name) return entry.lines.some((line) => line.trim() !== "");
    if (entry.name.startsWith("x-inboxguard-")) return false;
    if (entry.name === "return-path") return false;
    if (entry.name === "authentication-results") return auth.trustedEntries.has(entry);
    return true;
  });

  let action = "deliver";
  if (["SUSPICIOUS", "HIGH"].includes(assessment.bucket)) {
    action = "tag";
    if (config.tagSubject) {
      const tag = `[InboxGuard:${assessment.bucket}]`;
      const subjectEntry = filteredEntries.find((entry) => entry.name === "subject");
      if (subjectEntry) {
        const colon = subjectEntry.lines[0].indexOf(":");
        const existing = subjectEntry.lines[0].slice(colon + 1).trim();
        const cleaned = existing.replace(/^(\[InboxGuard:[A-Z]+\]\s*)+/i, "").trim();
        subjectEntry.lines[0] = `Subject: ${tag}${cleaned ? ` ${cleaned}` : ""}`;
        subjectEntry.value = subjectEntry.lines.map((line, index) => (
          index === 0 ? line.slice(colon + 1).trim() : line.trim()
        )).join(" ");
      } else {
        filteredEntries.unshift({
          name: "subject",
          rawName: "Subject",
          value: `${tag} (no subject)`,
          lines: [`Subject: ${tag} (no subject)`]
        });
      }
    }
  }

  const verdictLine = `X-InboxGuard-Verdict: bucket=${assessment.bucket}; score=${assessment.score}; action=${assessment.action}; confidence=${assessment.confidence}`;
  const signalsLine = `X-InboxGuard-Signals: ${assessment.signals.map((item) => item.id).join(",") || "none"}`;
  const headerLines = [
    verdictLine,
    signalsLine,
    ...filteredEntries.flatMap((entry) => entry.lines)
  ].filter((line) => line !== "");
  const message = Buffer.concat([
    Buffer.from(`${headerLines.join("\r\n")}\r\n\r\n`, "utf8"),
    body
  ]);

  return { decision: "accept", action, assessment, message, reason: null };
}

export function processMessage(rawMessage, options = {}, envelope = null) {
  const input = Buffer.isBuffer(rawMessage)
    ? rawMessage
    : Buffer.from(String(rawMessage ?? "").replace(/\r?\n/g, "\r\n"), "utf8");
  const outcome = processMessageInternal(input, options, envelope);
  if (Buffer.isBuffer(rawMessage)) return outcome;
  return { ...outcome, message: outcome.message ? outcome.message.toString("utf8") : null };
}

function timingSafeTextEqual(a, b) {
  const left = crypto.createHash("sha256").update(String(a)).digest();
  const right = crypto.createHash("sha256").update(String(b)).digest();
  return crypto.timingSafeEqual(left, right);
}

function decodeBase64Strict(value) {
  const text = String(value ?? "");
  if (!text || text.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(text)) return null;
  const decoded = Buffer.from(text, "base64");
  if (decoded.toString("base64") !== text) return null;
  return decoded.toString("utf8");
}

function normalizeAuth(auth) {
  if (!auth) return { authenticate: null };
  if (typeof auth === "function") {
    return { authenticate: async (username, password) => Boolean(await auth(username, password)) };
  }

  const entries = [];
  if (Array.isArray(auth)) {
    for (const item of auth) {
      if (item && (item.username !== undefined || item.user !== undefined)) {
        entries.push({ username: item.username ?? item.user, password: item.password ?? item.pass });
      }
    }
  } else if (Array.isArray(auth.users)) {
    for (const item of auth.users) {
      if (item && (item.username !== undefined || item.user !== undefined)) {
        entries.push({ username: item.username ?? item.user, password: item.password ?? item.pass });
      }
    }
  } else if (auth.users && typeof auth.users === "object") {
    for (const [username, password] of Object.entries(auth.users)) {
      entries.push({ username, password });
    }
  } else if (auth.username !== undefined || auth.user !== undefined) {
    entries.push({ username: auth.username ?? auth.user, password: auth.password ?? auth.pass });
  }

  const users = new Map();
  for (const entry of entries) {
    if (entry.username !== undefined && entry.password !== undefined) {
      users.set(String(entry.username), String(entry.password));
    }
  }
  if (!users.size) return { authenticate: null };

  return {
    authenticate: async (username, password) => {
      const known = users.has(username);
      const expected = known ? users.get(username) : "\u0000inboxguard-invalid-user";
      const matches = timingSafeTextEqual(password, expected);
      return known && matches;
    }
  };
}

function normalizeTlsConfig(value) {
  if (!value) return null;
  if (!value.key || !value.cert) throw new Error("tls requires both key and cert");
  return { key: value.key, cert: value.cert, ca: value.ca };
}

class Dialogue {
  constructor(socket) {
    this.socket = null;
    this.buffer = Buffer.alloc(0);
    this.replies = [];
    this.accum = null;
    this.waiter = null;
    this.error = null;
    this.onData = (chunk) => {
      const data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      this.buffer = this.buffer.length ? Buffer.concat([this.buffer, data]) : data;
      this.drain();
    };
    this.onError = (error) => this.fail(error);
    this.onClose = () => this.fail(new Error("upstream closed connection"));
    this.attach(socket);
  }

  attach(socket) {
    this.socket = socket;
    socket.on("data", this.onData);
    socket.on("error", this.onError);
    socket.on("close", this.onClose);
  }

  detachData(socket = this.socket) {
    if (socket) socket.removeListener("data", this.onData);
  }

  fail(error) {
    if (this.error) return;
    this.error = error;
    if (this.waiter) {
      const waiter = this.waiter;
      this.waiter = null;
      waiter.reject(error);
    }
  }

  drain() {
    let idx;
    while ((idx = this.buffer.indexOf(CRLF)) >= 0) {
      const line = this.buffer.subarray(0, idx).toString("utf8");
      this.buffer = this.buffer.subarray(idx + 2);
      this.handleLine(line);
    }
  }

  handleLine(line) {
    if (!this.accum) this.accum = [];
    this.accum.push(line);
    const complete = line.length < 4 || line[3] !== "-";
    if (!complete) return;
    const lines = this.accum;
    const reply = {
      code: Number(lines[0].slice(0, 3)),
      text: lines.map((part) => part.slice(4)).join(" "),
      lines
    };
    this.accum = null;
    if (this.waiter) {
      const waiter = this.waiter;
      this.waiter = null;
      waiter.resolve(reply);
    } else {
      this.replies.push(reply);
    }
  }

  nextReply(timeoutMs = 10000) {
    if (this.error) return Promise.reject(this.error);
    if (this.replies.length) return Promise.resolve(this.replies.shift());
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this.waiter) {
          this.waiter = null;
          reject(new Error("upstream timeout"));
        }
      }, timeoutMs);
      if (timer.unref) timer.unref();
      this.waiter = {
        resolve: (value) => { clearTimeout(timer); resolve(value); },
        reject: (error) => { clearTimeout(timer); reject(error); }
      };
    });
  }

  async expect(code, timeoutMs) {
    const reply = await this.nextReply(timeoutMs);
    if (reply.code !== code) throw new Error(`upstream replied ${reply.code}: ${reply.text}`);
    return reply;
  }

  send(data) {
    this.socket.write(data);
  }
}

function parseEhloExtensions(reply) {
  const extensions = new Map();
  for (const line of reply.lines.slice(1)) {
    const text = line.slice(4).trim();
    if (!text) continue;
    const match = text.match(/^([A-Za-z0-9-]+)(?:=|\s+)?(.*)$/);
    if (!match) continue;
    const keyword = match[1].toUpperCase();
    const value = (match[2] ?? "").trim();
    const existing = extensions.get(keyword);
    extensions.set(keyword, existing ? `${existing} ${value}`.trim() : value);
  }
  return extensions;
}

function safePath(value, label) {
  if (/[\r\n<>]/.test(value)) throw new Error(`invalid ${label}`);
  return value;
}

function clientTlsOptions(relay, host) {
  const options = {
    rejectUnauthorized: relay.rejectUnauthorized !== false,
    minVersion: relay.minVersion ?? "TLSv1.2"
  };
  if (!net.isIP(host)) options.servername = host;
  if (relay.ca !== undefined) options.ca = relay.ca;
  return options;
}

async function upgradeClientTls(dialogue, rawSocket, options, host, timeoutMs = 10000) {
  dialogue.detachData(rawSocket);
  const tlsSocket = tls.connect({ ...options, socket: rawSocket, host });
  dialogue.buffer = Buffer.alloc(0);
  dialogue.attach(tlsSocket);
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error("upstream TLS handshake timeout"));
    }, timeoutMs);
    if (timer.unref) timer.unref();
    const onSecure = () => {
      cleanup();
      resolve();
    };
    const onError = (error) => {
      cleanup();
      reject(error);
    };
    const cleanup = () => {
      clearTimeout(timer);
      tlsSocket.removeListener("secure", onSecure);
      tlsSocket.removeListener("error", onError);
    };
    tlsSocket.once("secure", onSecure);
    tlsSocket.once("error", onError);
  });
  return tlsSocket;
}

function dotStuffBuffer(messageBuffer) {
  const source = Buffer.isBuffer(messageBuffer) ? messageBuffer : Buffer.from(String(messageBuffer ?? ""), "utf8");
  const normalized = source.length >= 2 && source[source.length - 2] === 0x0d && source[source.length - 1] === 0x0a
    ? source.subarray(0, source.length - 2)
    : source;
  const chunks = [];
  let start = 0;
  while (start <= normalized.length) {
    let end = normalized.indexOf(CRLF, start);
    if (end < 0) end = normalized.length;
    const line = normalized.subarray(start, end);
    if (line.length && line[0] === 0x2e) chunks.push(Buffer.from("."));
    chunks.push(line);
    if (end === normalized.length) break;
    chunks.push(CRLF);
    start = end + 2;
  }
  chunks.push(CRLF, Buffer.from(".\r\n"));
  return Buffer.concat(chunks);
}

export async function relayMessage(relay, envelope, message) {
  const host = relay.host;
  const port = Number(relay.port);
  const secure = Boolean(relay.secure);
  const starttls = Boolean(relay.starttls);
  if (secure && starttls) throw new Error("relay cannot use both secure and starttls");
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("invalid relay address");
  }
  if (relay.auth && !secure && !starttls && !relay.allowInsecureAuth) {
    const loopback = host === "localhost" || host === "::1" || host === "127.0.0.1" || host.startsWith("127.");
    if (!loopback) {
      throw new Error("refusing to send SMTP relay credentials over plaintext; use relay STARTTLS/implicit TLS or allowInsecureAuth");
    }
  }

  const tlsOptions = clientTlsOptions(relay, host);
  let socket = secure
    ? tls.connect({ host, port, ...tlsOptions })
    : net.connect({ host, port });
  const dialogue = new Dialogue(socket);

  try {
    await dialogue.expect(220);
    const sendEhlo = async () => {
      dialogue.send("EHLO inboxguard.local\r\n");
      const reply = await dialogue.expect(250);
      return parseEhloExtensions(reply);
    };

    let extensions = await sendEhlo();
    if (starttls) {
      if (!extensions.has("STARTTLS")) throw new Error("upstream does not advertise STARTTLS");
      dialogue.send("STARTTLS\r\n");
      await dialogue.expect(220);
      socket = await upgradeClientTls(dialogue, socket, tlsOptions, host);
      extensions = await sendEhlo();
    }

    if (relay.auth) {
      const username = String(relay.auth.username ?? relay.auth.user ?? "");
      const password = String(relay.auth.password ?? relay.auth.pass ?? "");
      if (!username) throw new Error("relay auth requires a username");
      const authValue = extensions.get("AUTH") ?? "";
      const mechanisms = new Set(authValue.toUpperCase().split(/\s+/).filter(Boolean));
      const preferred = relay.auth.mechanism ? String(relay.auth.mechanism).toUpperCase() : null;
      let mechanism = null;
      if (preferred) {
        if (mechanisms.has(preferred)) mechanism = preferred;
      } else if (mechanisms.has("PLAIN")) {
        mechanism = "PLAIN";
      } else if (mechanisms.has("LOGIN")) {
        mechanism = "LOGIN";
      }
      if (!mechanism) throw new Error("upstream does not offer a supported AUTH mechanism");

      if (mechanism === "PLAIN") {
        const token = Buffer.from(`\0${username}\0${password}`, "utf8").toString("base64");
        dialogue.send(`AUTH PLAIN ${token}\r\n`);
        const reply = await dialogue.nextReply();
        if (reply.code !== 235) throw new Error(`upstream authentication failed (${reply.code})`);
      } else if (mechanism === "LOGIN") {
        dialogue.send("AUTH LOGIN\r\n");
        await dialogue.expect(334);
        dialogue.send(`${Buffer.from(username, "utf8").toString("base64")}\r\n`);
        await dialogue.expect(334);
        dialogue.send(`${Buffer.from(password, "utf8").toString("base64")}\r\n`);
        const reply = await dialogue.nextReply();
        if (reply.code !== 235) throw new Error(`upstream authentication failed (${reply.code})`);
      } else {
        throw new Error(`unsupported relay auth mechanism: ${mechanism}`);
      }
    }

    const mailFrom = envelope.mailFrom ? safePath(envelope.mailFrom, "sender") : "";
    dialogue.send(`MAIL FROM:<${mailFrom}>\r\n`);
    await dialogue.expect(250);

    if (!envelope.rcptTo.length) throw new Error("no recipients");
    for (const recipient of envelope.rcptTo) {
      dialogue.send(`RCPT TO:<${safePath(recipient, "recipient")}>\r\n`);
      const reply = await dialogue.nextReply();
      if (reply.code !== 250 && reply.code !== 251 && reply.code !== 252) {
        throw new Error(`recipient rejected (${reply.code}): ${recipient}`);
      }
    }

    dialogue.send("DATA\r\n");
    await dialogue.expect(354);
    dialogue.send(dotStuffBuffer(message));
    const finalReply = await dialogue.nextReply();
    if (finalReply.code !== 250) {
      const error = new Error(`upstream rejected message (${finalReply.code})`);
      error.smtpCode = finalReply.code;
      error.permanent = finalReply.code >= 500 && finalReply.code < 600;
      throw error;
    }

    dialogue.send("QUIT\r\n");
    try {
      await dialogue.nextReply(2000);
    } catch {
      // the upstream may close immediately after QUIT
    }
    if (!socket.destroyed) socket.end();
  } catch (error) {
    if (!socket.destroyed) socket.destroy();
    throw error;
  }
}

function parseHostPort(value) {
  const text = String(value ?? "").trim();
  let host;
  let portText;
  if (text.startsWith("[")) {
    const end = text.indexOf("]");
    if (end <= 1 || text[end + 1] !== ":") return null;
    host = text.slice(1, end);
    portText = text.slice(end + 2);
  } else {
    const idx = text.lastIndexOf(":");
    if (idx <= 0) return null;
    host = text.slice(0, idx);
    portText = text.slice(idx + 1);
  }
  const port = Number(portText);
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) return null;
  return { host, port };
}

const DEFAULTS = {
  listenHost: "127.0.0.1",
  listenPort: 2525,
  listenSecure: false,
  tls: null,
  relay: null,
  auth: null,
  requireAuth: false,
  requireTls: false,
  allowInsecureAuth: false,
  ownDomain: undefined,
  trustedDomains: [],
  vips: [],
  sensitivity: "medium",
  maxBytes: 1048576,
  maxRecipients: 100,
  maxLineBytes: 8192,
  maxConnections: 1000,
  timeoutMs: 300000,
  tagSubject: true,
  rejectHigh: false,
  rejectAmbiguousHeaders: true,
  allowMissingFrom: false,
  trustedAuthservIds: [],
  requireAuthenticationResults: false,
  requireDmarcPass: false,
  allowedRecipientDomains: [],
  restrictRecipientsToOwnDomain: true,
  verbose: false,
  onMessage: null
};

export function createGateway(options = {}) {
  const config = { ...DEFAULTS, ...options };
  const auth = normalizeAuth(config.auth);
  const hasAuth = typeof auth.authenticate === "function";
  const tlsConfig = normalizeTlsConfig(config.tls);
  const secureContext = tlsConfig
    ? tls.createSecureContext({
        key: tlsConfig.key,
        cert: tlsConfig.cert,
        minVersion: "TLSv1.2",
        ...(tlsConfig.ca !== undefined ? { ca: tlsConfig.ca } : {})
      })
    : null;

  if (config.listenSecure && !secureContext) {
    throw new Error("listenSecure requires tls key and cert");
  }
  if (config.requireTls && !secureContext) {
    throw new Error("requireTls requires tls key and cert");
  }
  if (config.requireAuth && !hasAuth) {
    throw new Error("requireAuth requires configured auth credentials");
  }
  if ((config.requireAuthenticationResults || config.requireDmarcPass) && !(config.trustedAuthservIds ?? []).length) {
    throw new Error("requireAuthenticationResults/requireDmarcPass require at least one trustedAuthservId");
  }
  const allowedRecipientDomains = (config.allowedRecipientDomains ?? []).map(parseDomain).filter(Boolean);
  if (!allowedRecipientDomains.length && config.ownDomain && config.restrictRecipientsToOwnDomain) {
    const own = parseDomain(config.ownDomain);
    if (own) allowedRecipientDomains.push(own);
  }
  const trustedAuthservIds = (config.trustedAuthservIds ?? [])
    .map((id) => String(id).trim())
    .filter(Boolean);
  config.trustedAuthservIds = trustedAuthservIds;
  if (hasAuth && !secureContext && !config.allowInsecureAuth) {
    throw new Error("SMTP AUTH requires TLS; configure tls or set allowInsecureAuth");
  }

  const sockets = new Set();

  function handleConnection(initialSocket, initialSecure = false) {
    let currentSocket = initialSocket;
    let secure = Boolean(initialSecure);
    let buffer = Buffer.alloc(0);
    let state = "command";
    let greeted = false;
    let esmtp = false;
    let authenticated = false;
    let authUser = null;
    let authPending = null;
    let authFailures = 0;
    let envelope = null;
    let dataLines = [];
    let dataBytes = 0;
    let dataTooBig = false;
    let closed = false;

    const trackSocket = (socket) => {
      sockets.add(socket);
      socket.once("close", () => {
        sockets.delete(socket);
        if (socket === currentSocket) closed = true;
      });
    };
    trackSocket(currentSocket);

    const writeLine = (line, callback) => {
      const socket = currentSocket;
      if (!socket || socket.destroyed || !socket.writable) {
        if (callback) callback();
        return;
      }
      try {
        socket.write(`${line}\r\n`, callback);
      } catch {
        if (callback) callback();
      }
    };
    const reply = (line) => writeLine(line);

    const clearTransaction = () => {
      envelope = null;
      dataLines = [];
      dataBytes = 0;
      dataTooBig = false;
    };

    const notify = (event) => {
      if (!config.onMessage) return;
      try {
        config.onMessage(event);
      } catch (error) {
        if (config.verbose) console.error(`onMessage error: ${error.message}`);
      }
    };

    const deliver = async (raw, current) => {
      const processed = processMessage(raw, config, current);
      if (processed.decision === "reject") {
        notify({
          action: "reject",
          reason: processed.reason,
          assessment: processed.assessment,
          envelope: current
        });
        const reason = processed.reason ?? "high-risk";
        const code = reason === "ambiguous-headers" || reason === "missing-from" || reason === "malformed-from"
          ? "550 5.6.0"
          : "550 5.7.1";
        return { reply: `${code} rejected by InboxGuard (${reason}; ${processed.assessment.bucket})` };
      }
      if (!config.relay) throw new Error("no relay configured");
      await relayMessage(config.relay, current, processed.message);
      notify({ action: processed.action, assessment: processed.assessment, envelope: current });
      return {};
    };

    const finishAuth = async (username, password) => {
      state = "authenticating";
      try {
        const ok = await auth.authenticate(username, password);
        if (ok) {
          authenticated = true;
          authUser = username;
          authFailures = 0;
          state = "command";
          reply("235 2.7.0 Authentication successful");
        } else {
          authenticated = false;
          authFailures += 1;
          state = "command";
          if (authFailures >= 10) {
            state = "closed";
            reply("421 4.7.0 too many authentication failures");
            if (currentSocket && !currentSocket.destroyed) currentSocket.end();
            return;
          }
          reply("535 5.7.8 Authentication credentials invalid");
        }
      } catch (error) {
        authFailures += 1;
        state = "command";
        if (config.verbose) console.error(`auth error: ${error.message}`);
        reply("454 4.7.0 temporary authentication failure");
      }
      if (!closed) drain();
    };

    const completePlain = (payload) => {
      const decoded = decodeBase64Strict(payload);
      if (decoded === null) {
        authFailures += 1;
        reply("501 5.5.2 invalid base64 data");
        return;
      }
      const fields = decoded.split("\0");
      let authzid = "";
      let username = "";
      let password = "";
      if (fields.length === 3) {
        [authzid, username, password] = fields;
      } else if (fields.length === 2) {
        [username, password] = fields;
      } else {
        authFailures += 1;
        reply("501 5.5.2 invalid PLAIN response");
        return;
      }
      if ((authzid && authzid !== username) || !username || !password) {
        authFailures += 1;
        reply("535 5.7.8 Authentication credentials invalid");
        return;
      }
      finishAuth(username, password);
    };

    const handleAuthLine = (lineBuf) => {
      const line = lineBuf.toString("utf8").trim();
      if (line === "*") {
        authPending = null;
        reply("501 5.7.0 authentication cancelled");
        return;
      }
      const pending = authPending;
      authPending = null;
      if (pending.mechanism === "PLAIN") {
        completePlain(line);
        return;
      }
      if (pending.step === "username") {
        const username = decodeBase64Strict(line);
        if (username === null) {
          authFailures += 1;
          reply("501 5.5.2 invalid base64 data");
          return;
        }
        if (!username) {
          authFailures += 1;
          reply("535 5.7.8 Authentication credentials invalid");
          return;
        }
        authPending = { mechanism: "LOGIN", step: "password", username };
        reply("334 UGFzc3dvcmQ6");
        return;
      }
      const password = decodeBase64Strict(line);
      if (password === null) {
        authFailures += 1;
        reply("501 5.5.2 invalid base64 data");
        return;
      }
      if (!password) {
        authFailures += 1;
        reply("535 5.7.8 Authentication credentials invalid");
        return;
      }
      finishAuth(pending.username, password);
    };

    const handleAuthCommand = (line) => {
      if (!hasAuth) {
        reply("502 5.5.1 AUTH not supported");
        return;
      }
      if (!esmtp) {
        reply("503 5.5.1 send EHLO first");
        return;
      }
      if (authenticated) {
        reply("503 5.5.1 already authenticated");
        return;
      }
      if (envelope) {
        reply("503 5.5.1 AUTH not permitted during a mail transaction");
        return;
      }
      if (!secure && !config.allowInsecureAuth) {
        reply("538 5.7.11 Encryption required for requested authentication mechanism");
        return;
      }
      if (authFailures >= 10) {
        state = "closed";
        reply("421 4.7.0 too many authentication failures");
        if (currentSocket && !currentSocket.destroyed) currentSocket.end();
        return;
      }

      const parts = line.trim().split(/\s+/);
      const mechanism = (parts[1] ?? "").toUpperCase();
      if (parts.length > 3) {
        reply("501 5.5.4 invalid AUTH syntax");
        return;
      }
      if (mechanism === "PLAIN") {
        if (parts[2] === undefined) {
          authPending = { mechanism: "PLAIN", step: "response" };
          reply("334 ");
        } else {
          completePlain(parts[2]);
        }
        return;
      }
      if (mechanism === "LOGIN") {
        if (parts[2] === undefined) {
          authPending = { mechanism: "LOGIN", step: "username" };
          reply("334 VXNlcm5hbWU6");
          return;
        }
        const username = decodeBase64Strict(parts[2]);
        if (username === null) {
          authFailures += 1;
          reply("501 5.5.2 invalid base64 data");
          return;
        }
        if (!username) {
          authFailures += 1;
          reply("535 5.7.8 Authentication credentials invalid");
          return;
        }
        authPending = { mechanism: "LOGIN", step: "password", username };
        reply("334 UGFzc3dvcmQ6");
        return;
      }
      reply("504 5.5.4 unrecognized authentication type");
    };

    const handleStartTls = () => {
      if (secure) {
        reply("503 5.5.1 TLS already active");
        return;
      }
      if (!secureContext) {
        reply("502 5.5.1 STARTTLS not supported");
        return;
      }
      if (envelope) {
        reply("503 5.5.1 STARTTLS not permitted during a mail transaction");
        return;
      }
      state = "upgrading";
      writeLine("220 2.0.0 Ready to start TLS", () => {
        const raw = currentSocket;
        raw.removeListener("data", onData);
        raw.removeListener("timeout", onTimeout);
        raw.setTimeout(0);
        buffer = Buffer.alloc(0);
        let tlsSocket;
        try {
          tlsSocket = new tls.TLSSocket(raw, {
            isServer: true,
            secureContext,
            minVersion: "TLSv1.2"
          });
        } catch {
          raw.destroy();
          return;
        }
        currentSocket = tlsSocket;
        secure = true;
        greeted = false;
        esmtp = false;
        authenticated = false;
        authUser = null;
        authPending = null;
        authFailures = 0;
        clearTransaction();
        state = "command";
        trackSocket(tlsSocket);
        tlsSocket.on("data", onData);
        tlsSocket.on("error", onError);
        tlsSocket.on("timeout", onTimeout);
        if (config.timeoutMs > 0) tlsSocket.setTimeout(config.timeoutMs);
      });
    };

    const normalizeDataLineEndings = (lineBuf) => {
      if (lineBuf.indexOf(0x0d) < 0 && lineBuf.indexOf(0x0a) < 0) return lineBuf;
      const chunks = [];
      let start = 0;
      for (let i = 0; i < lineBuf.length; i += 1) {
        if (lineBuf[i] !== 0x0d && lineBuf[i] !== 0x0a) continue;
        if (i > start) chunks.push(lineBuf.subarray(start, i));
        chunks.push(CRLF);
        if (lineBuf[i] === 0x0d && lineBuf[i + 1] === 0x0a) i += 1;
        start = i + 1;
      }
      if (start < lineBuf.length) chunks.push(lineBuf.subarray(start));
      return Buffer.concat(chunks);
    };

    const handleDataLine = (lineBuf) => {
      if (lineBuf.length === 1 && lineBuf[0] === 0x2e) {
        const chunks = [];
        for (let i = 0; i < dataLines.length; i += 1) {
          if (i) chunks.push(CRLF);
          chunks.push(dataLines[i]);
        }
        if (dataLines.length) chunks.push(CRLF);
        const raw = Buffer.concat(chunks);
        const current = envelope ?? { mailFrom: "", rcptTo: [] };
        const tooBig = dataTooBig;
        clearTransaction();
        if (tooBig) {
          state = "command";
          reply("552 5.3.4 message exceeds size limit");
          drain();
          return;
        }
        state = "delivering";
        deliver(raw, current)
          .then((outcome) => {
            state = "command";
            if (outcome.reply) reply(outcome.reply);
            else reply("250 2.0.0 OK delivered");
            drain();
          })
          .catch((error) => {
            state = "command";
            if (config.verbose) console.error(`delivery error: ${error.message}`);
            if (error.permanent && Number.isInteger(error.smtpCode) && error.smtpCode >= 500 && error.smtpCode < 600) {
              reply(`${error.smtpCode} 5.7.1 upstream rejected message`);
            } else {
              reply("451 4.3.0 temporary delivery failure");
            }
            drain();
          });
        return;
      }

      let unstuffedBuf = lineBuf;
      if (lineBuf.length >= 2 && lineBuf[0] === 0x2e && lineBuf[1] === 0x2e) {
        unstuffedBuf = lineBuf.subarray(1);
      }
      const normalizedBuf = normalizeDataLineEndings(unstuffedBuf);
      dataBytes += normalizedBuf.length + 2;
      if (dataBytes > config.maxBytes) {
        dataTooBig = true;
        dataLines = [];
      } else if (!dataTooBig) {
        dataLines.push(normalizedBuf);
      }
    };

    const onLine = (lineBuf) => {
      if (authPending) {
        handleAuthLine(lineBuf);
        return;
      }
      if (state === "data") {
        handleDataLine(lineBuf);
        return;
      }
      if (state !== "command") return;

      const line = lineBuf.toString("utf8");
      if (/[\u0000-\u0008\u000A-\u001F\u007F]/.test(line)) {
        reply("500 5.5.2 invalid control character");
        return;
      }
      if (!line.trim()) {
        reply("500 5.5.1 empty command");
        return;
      }
      const match = line.match(/^([A-Za-z]+)(?:\s+(.*))?$/);
      if (!match) {
        reply("500 5.5.1 command not recognized");
        return;
      }
      const verb = match[1].toUpperCase();
      const argument = match[2] ?? "";

      if (verb === "EHLO") {
        if (!argument.trim()) {
          reply("501 5.5.4 EHLO requires a domain");
          return;
        }
        clearTransaction();
        greeted = true;
        esmtp = true;
        reply("250-inboxguard.local");
        const capabilities = [`SIZE ${config.maxBytes}`, "8BITMIME", "ENHANCEDSTATUSCODES"];
        if (hasAuth && (secure || config.allowInsecureAuth)) capabilities.push("AUTH PLAIN LOGIN");
        if (secureContext && !secure) capabilities.push("STARTTLS");
        capabilities.push("HELP");
        capabilities.forEach((capability, index) => {
          reply(`250${index === capabilities.length - 1 ? " " : "-"}${capability}`);
        });
      } else if (verb === "HELO") {
        if (!argument.trim()) {
          reply("501 5.5.4 HELO requires a domain");
          return;
        }
        clearTransaction();
        greeted = true;
        esmtp = false;
        reply("250 inboxguard.local");
      } else if (verb === "AUTH") {
        handleAuthCommand(line);
      } else if (verb === "MAIL") {
        if (!greeted) {
          reply("503 5.5.1 send HELO or EHLO first");
          return;
        }
        if (config.requireTls && !secure) {
          reply("530 5.7.0 Must issue a STARTTLS command first");
          return;
        }
        if (config.requireAuth && !authenticated) {
          reply("530 5.7.0 Authentication required");
          return;
        }
        const address = line.match(/^MAIL\s+FROM:\s*<([^>]*)>(.*)$/i);
        if (!address) {
          reply("501 5.5.4 syntax: MAIL FROM:<address>");
          return;
        }
        const senderAddress = address[1].trim();
        if (senderAddress) {
          const parsedSender = parseAddressList(senderAddress)[0];
          if (!parsedSender?.address || !parsedSender.domain) {
            reply("501 5.1.7 bad sender address syntax");
            return;
          }
        }
        const params = address[2] ?? "";
        const sizeParam = params.match(/\bSIZE=(\d+)\b/i);
        if (sizeParam && Number(sizeParam[1]) > config.maxBytes) {
          reply("552 5.3.4 message size exceeds fixed maximum message size");
          return;
        }
        clearTransaction();
        envelope = { mailFrom: senderAddress, rcptTo: [] };
        reply("250 2.1.0 sender OK");
      } else if (verb === "RCPT") {
        if (!greeted) {
          reply("503 5.5.1 send HELO or EHLO first");
          return;
        }
        if (config.requireTls && !secure) {
          reply("530 5.7.0 Must issue a STARTTLS command first");
          return;
        }
        if (config.requireAuth && !authenticated) {
          reply("530 5.7.0 Authentication required");
          return;
        }
        if (!envelope) {
          reply("503 5.5.1 need MAIL first");
          return;
        }
        const matchRcpt = line.match(/^RCPT\s+TO:\s*<([^>]+)>/i);
        if (!matchRcpt) {
          reply("501 5.5.4 syntax: RCPT TO:<address>");
          return;
        }
        const recipientAddress = matchRcpt[1].trim();
        const parsedRecipient = parseAddressList(recipientAddress)[0];
        const recipientDomain = parsedRecipient?.address ? parseDomain(parsedRecipient.domain) : null;
        if (!recipientDomain) {
          reply("501 5.1.3 bad recipient address syntax");
          return;
        }
        if (allowedRecipientDomains.length && !allowedRecipientDomains.some((allowed) => (
          recipientDomain.ascii === allowed.ascii || recipientDomain.ascii.endsWith(`.${allowed.ascii}`)
        ))) {
          reply("550 5.7.1 relay access denied");
          return;
        }
        if (envelope.rcptTo.length >= config.maxRecipients) {
          reply("452 4.5.3 too many recipients");
          return;
        }
        envelope.rcptTo.push(recipientAddress);
        reply("250 2.1.5 recipient OK");
      } else if (verb === "DATA") {
        if (!greeted) {
          reply("503 5.5.1 send HELO or EHLO first");
          return;
        }
        if (config.requireTls && !secure) {
          reply("530 5.7.0 Must issue a STARTTLS command first");
          return;
        }
        if (config.requireAuth && !authenticated) {
          reply("530 5.7.0 Authentication required");
          return;
        }
        if (!envelope || !envelope.rcptTo.length) {
          reply("503 5.5.1 need MAIL and RCPT first");
          return;
        }
        if (argument.trim()) {
          reply("501 5.5.4 DATA takes no arguments");
          return;
        }
        state = "data";
        dataLines = [];
        dataBytes = 0;
        dataTooBig = false;
        reply("354 end data with <CR><LF>.<CR><LF>");
      } else if (verb === "RSET") {
        clearTransaction();
        reply("250 2.0.0 reset");
      } else if (verb === "NOOP") {
        reply("250 2.0.0 OK");
      } else if (verb === "QUIT") {
        state = "closed";
        writeLine("221 2.0.0 bye", () => {
          if (currentSocket && !currentSocket.destroyed) currentSocket.end();
        });
      } else if (verb === "STARTTLS") {
        if (argument.trim()) {
          reply("501 5.5.4 STARTTLS takes no arguments");
          return;
        }
        handleStartTls();
      } else if (verb === "VRFY") {
        reply("252 2.1.5 cannot VRFY user, but will accept message");
      } else if (verb === "EXPN") {
        reply("502 5.5.1 EXPN not supported");
      } else if (verb === "HELP") {
        reply("214 2.0.0 commands: EHLO HELO STARTTLS AUTH MAIL RCPT DATA RSET NOOP QUIT HELP");
      } else {
        reply("500 5.5.1 command not recognized");
      }
    };

    const onData = (chunk) => {
      const data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      buffer = buffer.length ? Buffer.concat([buffer, data]) : data;
      drain();
    };
    const onError = (error) => {
      if (config.verbose) console.error(`connection error: ${error.message}`);
      if (currentSocket && !currentSocket.destroyed) currentSocket.destroy();
    };
    const onTimeout = () => {
      writeLine("421 4.4.2 idle timeout");
      if (currentSocket && !currentSocket.destroyed) currentSocket.end();
    };
    const drain = () => {
      while (
        !closed &&
        state !== "delivering" &&
        state !== "authenticating" &&
        state !== "upgrading" &&
        state !== "closed"
      ) {
        const idx = buffer.indexOf(CRLF);
        if (idx < 0) {
          const limit = state === "data" ? config.maxBytes + 1024 : config.maxLineBytes;
          if (buffer.length > limit) {
            if (state === "data") {
              dataTooBig = true;
              dataLines = [];
              buffer = Buffer.alloc(0);
              return;
            }
            buffer = Buffer.alloc(0);
            reply("500 5.5.2 line too long");
          }
          return;
        }
        if (state !== "data" && idx > config.maxLineBytes) {
          buffer = buffer.subarray(idx + 2);
          reply("500 5.5.2 line too long");
          continue;
        }
        const lineBuf = buffer.subarray(0, idx);
        buffer = buffer.subarray(idx + 2);
        onLine(lineBuf);
      }
    };

    writeLine("220 inboxguard.local ESMTP InboxGuard gateway ready");
    if (config.timeoutMs > 0) currentSocket.setTimeout(config.timeoutMs);
    currentSocket.on("data", onData);
    currentSocket.on("error", onError);
    currentSocket.on("timeout", onTimeout);
  }

  const server = config.listenSecure
    ? tls.createServer(
        {
          key: tlsConfig.key,
          cert: tlsConfig.cert,
          ...(tlsConfig.ca !== undefined ? { ca: tlsConfig.ca } : {}),
          minVersion: "TLSv1.2"
        },
        (socket) => handleConnection(socket, true)
      )
    : net.createServer((socket) => handleConnection(socket, false));
  if (Number.isInteger(config.maxConnections) && config.maxConnections > 0) {
    server.maxConnections = config.maxConnections;
  }

  return {
    server,
    config,
    listen(port = config.listenPort, host = config.listenHost) {
      return new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(port, host, () => {
          server.removeListener("error", reject);
          resolve(server.address());
        });
      });
    },
    close() {
      return new Promise((resolve) => {
        for (const socket of sockets) socket.destroy();
        server.close(() => resolve());
      });
    }
  };
}

function usage() {
  console.log(`inboxguard gateway — zero-dependency SMTP inbound gateway

Usage:
  node src/gateway.js --relay 127.0.0.1:2526 [options]

Listener options:
  --listen host:port       listen address (default 127.0.0.1:2525)
  --listen-secure          use implicit TLS on the listener (requires TLS cert/key)
  --tls-cert file          TLS certificate PEM for STARTTLS or implicit TLS
  --tls-key file           TLS private key PEM for STARTTLS or implicit TLS
  --auth-user user         inbound SMTP AUTH username (or INBOXGUARD_SMTP_USER)
  --auth-pass pass         inbound SMTP AUTH password (or INBOXGUARD_SMTP_PASS)
  --auth-file file         file of user:password lines for inbound SMTP AUTH
  --require-auth           require SMTP AUTH before MAIL FROM
  --require-tls            require STARTTLS/implicit TLS before MAIL FROM
  --allow-insecure-auth    allow AUTH without TLS (loopback/testing only)
  --max-connections n      maximum concurrent client connections (default 1000)
  --timeout-seconds n      idle timeout in seconds, 0 disables (default 300)

Relay options:
  --relay host:port        upstream SMTP server to deliver accepted mail to (required; use [ipv6]:port for IPv6)
  --relay-secure           connect to upstream with implicit TLS (port 465 style)
  --relay-starttls         require STARTTLS to the upstream
  --relay-ca file          custom CA certificate bundle for upstream TLS
  --relay-insecure         disable upstream TLS certificate verification
  --relay-allow-insecure-auth allow upstream AUTH over plaintext to a non-loopback relay
  --relay-user user        upstream SMTP AUTH username (or INBOXGUARD_RELAY_USER)
  --relay-pass pass        upstream SMTP AUTH password (or INBOXGUARD_RELAY_PASS)

Detection options:
  --own-domain domain      your organization's domain
  --trusted domains        comma-separated trusted partner domains
  --vips "Name <a@b>;..."  semicolon-separated protected people
  --sensitivity level      low | medium | high (default medium)
  --max-bytes n            reject messages larger than n bytes (default 1048576)
  --recipient-domain d     comma-separated recipient domains to accept (default: --own-domain)
  --allow-any-recipient    do not restrict recipients to --own-domain
  --trusted-authserv-id id comma-separated Authentication-Results authserv-ids to trust
  --require-auth-results   reject mail without a trusted Authentication-Results header
  --require-dmarc-pass     reject mail unless a trusted header reports dmarc=pass
  --allow-ambiguous-headers allow duplicate From/Reply-To/Return-Path headers instead of rejecting
  --allow-missing-from     allow messages without a parseable From header
  --no-tag-subject         do not add [InboxGuard:BUCKET] to suspicious subjects
  --reject-high            reject HIGH messages at SMTP time instead of tagging
  --verbose                print gateway events
  --help

The listener supports STARTTLS and AUTH PLAIN/LOGIN when TLS and credentials
are configured. Upstream relay supports plain SMTP, STARTTLS, implicit TLS, and
AUTH PLAIN/LOGIN. Untrusted Authentication-Results, Return-Path, and
X-InboxGuard-* headers are stripped before relaying. Prefer environment
variables or --auth-file over command-line passwords so secrets do not appear
in process listings.`);
}

function parseVips(value) {
  if (!value) return [];
  return String(value).split(";").map((item) => item.trim()).filter(Boolean);
}

function readPemFile(filePath, label) {
  try {
    return readFileSync(filePath, "utf8");
  } catch (error) {
    throw new Error(`cannot read ${label} "${filePath}": ${error.message}`);
  }
}

function readAuthFile(filePath) {
  const content = readPemFile(filePath, "auth file");
  const users = [];
  for (const line of content.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const idx = trimmed.indexOf(":");
    if (idx <= 0) throw new Error(`invalid auth file line in "${filePath}"`);
    users.push({ username: trimmed.slice(0, idx), password: trimmed.slice(idx + 1) });
  }
  return users;
}

function loadInboundAuth(flag, env) {
  const users = [];
  const authFile = flag("--auth-file");
  if (authFile) users.push(...readAuthFile(authFile));
  const username = flag("--auth-user") ?? env.INBOXGUARD_SMTP_USER;
  const password = flag("--auth-pass") ?? env.INBOXGUARD_SMTP_PASS;
  if (username !== undefined || password !== undefined) {
    if (!username || password === undefined) {
      throw new Error("provide both --auth-user and --auth-pass (or INBOXGUARD_SMTP_USER/INBOXGUARD_SMTP_PASS)");
    }
    users.push({ username, password });
  }
  return users.length ? { users } : null;
}

function loadRelayAuth(flag, env) {
  const username = flag("--relay-user") ?? env.INBOXGUARD_RELAY_USER;
  const password = flag("--relay-pass") ?? env.INBOXGUARD_RELAY_PASS;
  if (username === undefined && password === undefined) return null;
  if (!username || password === undefined) {
    throw new Error("provide both --relay-user and --relay-pass (or INBOXGUARD_RELAY_USER/INBOXGUARD_RELAY_PASS)");
  }
  return { username, password };
}

function main() {
  const args = process.argv.slice(2);
  if (args.includes("--help") || args.includes("-h")) {
    usage();
    return;
  }
  const flag = (name) => {
    const index = args.indexOf(name);
    return index >= 0 ? args[index + 1] : undefined;
  };

  try {
    const relay = parseHostPort(flag("--relay") ?? "");
    if (!relay) {
      console.error("error: --relay host:port is required\n");
      usage();
      process.exitCode = 1;
      return;
    }

    const listen = parseHostPort(flag("--listen") ?? "127.0.0.1:2525");
    if (!listen) {
      console.error("error: --listen must be host:port\n");
      process.exitCode = 1;
      return;
    }

    const sensitivity = flag("--sensitivity") ?? "medium";
    if (!["low", "medium", "high"].includes(sensitivity)) {
      console.error("error: --sensitivity must be low, medium, or high\n");
      process.exitCode = 1;
      return;
    }

    const maxBytes = flag("--max-bytes") === undefined ? DEFAULTS.maxBytes : Number(flag("--max-bytes"));
    if (!Number.isInteger(maxBytes) || maxBytes < 1) {
      console.error("error: --max-bytes must be a positive integer\n");
      process.exitCode = 1;
      return;
    }

    const timeoutSeconds = flag("--timeout-seconds") === undefined
      ? DEFAULTS.timeoutMs / 1000
      : Number(flag("--timeout-seconds"));
    if (!Number.isFinite(timeoutSeconds) || timeoutSeconds < 0) {
      console.error("error: --timeout-seconds must be a non-negative number\n");
      process.exitCode = 1;
      return;
    }

    const relaySecure = args.includes("--relay-secure");
    const relayStarttls = args.includes("--relay-starttls");
    if (relaySecure && relayStarttls) {
      console.error("error: --relay-secure and --relay-starttls are mutually exclusive\n");
      process.exitCode = 1;
      return;
    }

    const tlsCertPath = flag("--tls-cert");
    const tlsKeyPath = flag("--tls-key");
    if (Boolean(tlsCertPath) !== Boolean(tlsKeyPath)) {
      console.error("error: --tls-cert and --tls-key must be provided together\n");
      process.exitCode = 1;
      return;
    }
    const tlsConfig = tlsCertPath && tlsKeyPath
      ? {
          cert: readPemFile(tlsCertPath, "TLS certificate"),
          key: readPemFile(tlsKeyPath, "TLS key")
        }
      : null;

    const listenSecure = args.includes("--listen-secure");
    if (listenSecure && !tlsConfig) {
      console.error("error: --listen-secure requires --tls-cert and --tls-key\n");
      process.exitCode = 1;
      return;
    }

    const maxConnections = flag("--max-connections") === undefined
      ? DEFAULTS.maxConnections
      : Number(flag("--max-connections"));
    if (!Number.isInteger(maxConnections) || maxConnections < 1) {
      console.error("error: --max-connections must be a positive integer\n");
      process.exitCode = 1;
      return;
    }

    const allowInsecureAuth = args.includes("--allow-insecure-auth");
    const requireAuth = args.includes("--require-auth");
    const requireTls = args.includes("--require-tls");
    if (requireTls && !tlsConfig) {
      console.error("error: --require-tls requires --tls-cert and --tls-key\n");
      process.exitCode = 1;
      return;
    }
    const authConfig = loadInboundAuth(flag, process.env);
    if (requireAuth && !authConfig) {
      console.error("error: --require-auth requires configured auth users\n");
      process.exitCode = 1;
      return;
    }
    if (authConfig && !tlsConfig && !allowInsecureAuth) {
      console.error("error: SMTP AUTH requires TLS; set --tls-cert/--tls-key or pass --allow-insecure-auth for testing\n");
      process.exitCode = 1;
      return;
    }
    const trustedAuthservIds = (flag("--trusted-authserv-id") ?? "")
      .split(",").map((item) => item.trim()).filter(Boolean);
    const requireAuthenticationResults = args.includes("--require-auth-results");
    const requireDmarcPass = args.includes("--require-dmarc-pass");
    if ((requireAuthenticationResults || requireDmarcPass) && !trustedAuthservIds.length) {
      console.error("error: --require-auth-results/--require-dmarc-pass require --trusted-authserv-id\n");
      process.exitCode = 1;
      return;
    }
    const allowedRecipientDomains = (flag("--recipient-domain") ?? "")
      .split(",").map((item) => item.trim()).filter(Boolean);

    const relayAuth = loadRelayAuth(flag, process.env);
    const relayCaPath = flag("--relay-ca");
    const relayConfig = {
      ...relay,
      secure: relaySecure,
      starttls: relayStarttls,
      rejectUnauthorized: !args.includes("--relay-insecure"),
      allowInsecureAuth: args.includes("--relay-allow-insecure-auth"),
      ...(relayCaPath ? { ca: readPemFile(relayCaPath, "relay CA bundle") } : {}),
      ...(relayAuth ? { auth: relayAuth } : {})
    };

    const verbose = args.includes("--verbose");
    const config = {
      listenHost: listen.host,
      listenPort: listen.port,
      listenSecure,
      tls: tlsConfig,
      relay: relayConfig,
      auth: authConfig,
      requireAuth,
      requireTls,
      allowInsecureAuth,
      ownDomain: flag("--own-domain"),
      trustedDomains: (flag("--trusted") ?? "").split(",").map((item) => item.trim()).filter(Boolean),
      vips: parseVips(flag("--vips")),
      sensitivity,
      maxBytes,
      maxConnections,
      timeoutMs: Math.round(timeoutSeconds * 1000),
      tagSubject: !args.includes("--no-tag-subject"),
      rejectHigh: args.includes("--reject-high"),
      rejectAmbiguousHeaders: !args.includes("--allow-ambiguous-headers"),
      allowMissingFrom: args.includes("--allow-missing-from"),
      trustedAuthservIds,
      requireAuthenticationResults,
      requireDmarcPass,
      allowedRecipientDomains,
      restrictRecipientsToOwnDomain: !args.includes("--allow-any-recipient"),
      verbose,
      onMessage: verbose
        ? (event) => {
            const recipients = (event.envelope?.rcptTo ?? []).join(",");
            console.error(
              `[inboxguard] action=${event.action} bucket=${event.assessment.bucket} score=${event.assessment.score} from=${event.envelope?.mailFrom ?? ""} rcpt=${recipients}`
            );
          }
        : null
    };

    const gateway = createGateway(config);
    gateway.listen().then((address) => {
      const bound = typeof address === "string" ? address : `${address.address}:${address.port}`;
      const relayMode = relaySecure ? " with TLS" : relayStarttls ? " with STARTTLS" : "";
      const listenerMode = listenSecure ? "implicit TLS" : tlsConfig ? "STARTTLS available" : "plain";
      console.log(
        `inboxguard gateway listening on ${bound} (${listenerMode}), relaying to ${relay.host}:${relay.port}${relayMode}`
      );
      const loopbackListen = ["127.0.0.1", "::1", "localhost"].includes(listen.host) || listen.host.startsWith("127.");
      const recipientRestricted = allowedRecipientDomains.length > 0 ||
        (Boolean(flag("--own-domain")) && !args.includes("--allow-any-recipient"));
      if (!loopbackListen && !recipientRestricted) {
        console.error(
          "warning: listening on a non-loopback address without recipient domain restrictions; configure --own-domain/--recipient-domain or restrict recipients at the upstream relay"
        );
      }
      const shutdown = () => {
        gateway.close().then(() => process.exit(0));
      };
      process.once("SIGINT", shutdown);
      process.once("SIGTERM", shutdown);
    }).catch((error) => {
      console.error(`error: ${error.message}`);
      process.exitCode = 1;
    });
  } catch (error) {
    console.error(`error: ${error.message}`);
    process.exitCode = 1;
  }
}

const entryPoint = process.argv[1] ? pathToFileURL(process.argv[1]).href : "";
if (import.meta.url === entryPoint) {
  main();
}
