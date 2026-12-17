const HIDDEN = /[\u200B-\u200D\u2060\uFEFF\u180E]/g;
const BIDI = /[\u202A-\u202E\u2066-\u2069]/g;
const HIDDEN_TEST = /[\u200B-\u200D\u2060\uFEFF\u180E]/;
const BIDI_TEST = /[\u202A-\u202E\u2066-\u2069]/;

const HOMOGLYPHS = {
  "\u0430": "a", "\u0432": "b", "\u0435": "e", "\u043A": "k",
  "\u043C": "m", "\u043D": "h", "\u043E": "o", "\u0440": "p",
  "\u0441": "c", "\u0442": "t", "\u0443": "y", "\u0445": "x",
  "\u0456": "i", "\u0458": "j", "\u0455": "s", "\u0501": "d",
  "\u04BB": "h", "\u04CF": "l",
  "\u03B1": "a", "\u03B2": "b", "\u03B5": "e", "\u03B9": "i",
  "\u03BA": "k", "\u03BD": "v", "\u03BF": "o", "\u03C1": "p",
  "\u03C4": "t", "\u03C5": "u", "\u03C7": "x", "\u03B3": "y",
  "\u0585": "o", "\u057D": "u", "\u0581": "g"
};

const DIGIT_HOMOGLYPHS = {
  "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t"
};

const PUBLIC_SUFFIXES = new Set([
  "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
  "com.au", "net.au", "org.au", "edu.au", "gov.au",
  "co.nz", "net.nz", "org.nz",
  "co.za", "org.za", "net.za",
  "com.br", "net.br", "org.br",
  "com.mx", "com.ar", "com.co", "com.pe", "com.ve", "com.ec",
  "co.jp", "ne.jp", "or.jp",
  "co.kr", "or.kr",
  "co.in", "net.in", "org.in",
  "com.sg", "com.hk", "com.tw", "com.cn", "com.my", "com.ph",
  "com.tr", "com.ng", "com.gh", "com.ke", "co.ke", "com.eg", "com.sa",
  "com.pk", "com.bd", "com.ua", "com.pl", "com.ru", "co.il",
  "com.es", "com.fr", "com.de", "com.it", "com.nl", "com.be",
  "com.pt", "com.gr", "com.se", "com.no", "com.dk", "com.fi"
]);

const BRAND_TOKENS = new Set([
  "login", "logins", "signin", "signins", "secure", "security", "verify",
  "verification", "verifications", "account", "accounts", "update", "updates",
  "billing", "payment", "payments", "support", "supports", "portal", "auth",
  "mail", "office", "docs", "service", "services", "help", "notification",
  "notifications", "alert", "alerts", "confirm", "confirmation", "confirmations",
  "invoice", "invoices", "recovery", "unlock"
]);

const ROLE_KEYWORDS = [
  { role: "CEO", tokens: ["ceo"] },
  { role: "CFO", tokens: ["cfo"] },
  { role: "COO", tokens: ["coo"] },
  { role: "CTO", tokens: ["cto"] },
  { role: "Founder", tokens: ["founder"] },
  { role: "Owner", tokens: ["owner"] },
  { role: "Finance", tokens: ["finance"] },
  { role: "Accounts", tokens: ["accounts"] },
  { role: "Payroll", tokens: ["payroll"] },
  { role: "HR", tokens: ["hr"] },
  { role: "Human Resources", tokens: ["human", "resources"] },
  { role: "IT Support", tokens: ["it", "support"] },
  { role: "Administrator", tokens: ["administrator"] },
  { role: "Admin", tokens: ["admin"] }
];

export const DEFAULT_BRANDS = [
  { name: "Microsoft", domains: ["microsoft.com", "microsoftonline.com", "office.com", "live.com", "outlook.com"], keywords: ["microsoft 365", "office 365", "outlook"] },
  { name: "Google", domains: ["google.com", "gmail.com", "googlemail.com", "youtube.com", "googleusercontent.com"], keywords: ["google workspace", "g suite"] },
  { name: "PayPal", domains: ["paypal.com", "paypal.me"], keywords: ["paypal"] },
  { name: "Apple", domains: ["apple.com", "icloud.com"], keywords: ["apple id", "icloud"] },
  { name: "Amazon", domains: ["amazon.com", "amazon.co.uk", "amazon.de", "amazon.fr", "amazon.co.jp", "amazonaws.com"], keywords: ["amazon", "aws"] },
  { name: "Meta", domains: ["meta.com", "facebook.com", "instagram.com", "whatsapp.com"], keywords: ["facebook", "instagram", "whatsapp"] },
  { name: "Stripe", domains: ["stripe.com"], keywords: ["stripe"] },
  { name: "DocuSign", domains: ["docusign.com", "docusign.net"], keywords: ["docusign"] },
  { name: "Dropbox", domains: ["dropbox.com"], keywords: ["dropbox"] },
  { name: "LinkedIn", domains: ["linkedin.com"], keywords: ["linkedin"] },
  { name: "Adobe", domains: ["adobe.com"], keywords: ["adobe"] },
  { name: "Zoom", domains: ["zoom.us"], keywords: ["zoom"] },
  { name: "Slack", domains: ["slack.com"], keywords: ["slack"] },
  { name: "GitHub", domains: ["github.com"], keywords: ["github"] },
  { name: "DHL", domains: ["dhl.com"], keywords: ["dhl"] },
  { name: "FedEx", domains: ["fedex.com"], keywords: ["fedex"] },
  { name: "UPS", domains: ["ups.com"], keywords: ["ups"] },
  { name: "HSBC", domains: ["hsbc.com", "hsbc.co.uk"], keywords: ["hsbc"] },
  { name: "Barclays", domains: ["barclays.co.uk", "barclays.com"], keywords: ["barclays"] },
  { name: "GTBank", domains: ["gtbank.com"], keywords: ["gtbank", "gt bank", "guaranty trust"] },
  { name: "Access Bank", domains: ["accessbankplc.com"], keywords: ["access bank"] },
  { name: "FirstBank", domains: ["firstbanknigeria.com"], keywords: ["first bank", "firstbank"] },
  { name: "Zenith Bank", domains: ["zenithbank.com"], keywords: ["zenith bank"] },
  { name: "UBA", domains: ["ubagroup.com"], keywords: ["uba", "united bank for africa"] },
  { name: "Flutterwave", domains: ["flutterwave.com"], keywords: ["flutterwave"] },
  { name: "Paystack", domains: ["paystack.com"], keywords: ["paystack"] },
  { name: "Kuda", domains: ["kuda.com"], keywords: ["kuda"] },
  { name: "Moniepoint", domains: ["moniepoint.com"], keywords: ["moniepoint"] },
  { name: "Opay", domains: ["opayweb.com"], keywords: ["opay"] }
];

export function cleanText(value = "") {
  return String(value ?? "")
    .normalize("NFKC")
    .replace(HIDDEN, "")
    .replace(BIDI, "")
    .replace(/\s+/g, " ")
    .trim();
}

export function compareText(value = "") {
  return cleanText(value).toLowerCase();
}

export function hasHidden(value = "") {
  const text = String(value ?? "");
  return HIDDEN_TEST.test(text) || BIDI_TEST.test(text);
}

export function hasMixedScript(value = "") {
  const text = String(value ?? "");
  return /[a-z]/i.test(text) && /[\u0400-\u04FF\u0370-\u03FF\u0530-\u058F]/.test(text);
}

export function tokenize(value = "") {
  return compareText(value).split(/[^\p{L}\p{N}]+/u).filter(Boolean);
}

function skeletonToken(token) {
  let out = "";
  for (const ch of token) {
    if (/[\p{L}\p{N}]/u.test(ch)) out += HOMOGLYPHS[ch] ?? DIGIT_HOMOGLYPHS[ch] ?? ch;
  }
  return out;
}

export function skeleton(value = "") {
  return tokenize(value).map(skeletonToken).join("");
}

function containsWindow(words, needle) {
  if (!needle.length || words.length < needle.length) return false;
  outer: for (let i = 0; i + needle.length <= words.length; i += 1) {
    for (let j = 0; j < needle.length; j += 1) {
      if (words[i + j] !== needle[j]) continue outer;
    }
    return true;
  }
  return false;
}

function decodeQEncoding(payload) {
  const bytes = [];
  const text = payload.replace(/_/g, " ");
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === "=" && /^[0-9A-Fa-f]{2}$/.test(text.slice(i + 1, i + 3))) {
      bytes.push(parseInt(text.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      bytes.push(text.charCodeAt(i) & 0xff);
    }
  }
  return Buffer.from(bytes);
}

function decodeCharset(bytes, charset) {
  const raw = String(charset ?? "utf-8").trim().toLowerCase().replace(/["']/g, "");
  const label =
    raw === "utf8" ? "utf-8" :
    raw === "latin1" || raw === "latin-1" ? "iso-8859-1" :
    raw === "cp1252" ? "windows-1252" : raw;
  try {
    return new TextDecoder(label, { fatal: false }).decode(bytes);
  } catch {
    try {
      return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    } catch {
      return bytes.toString("latin1");
    }
  }
}

export function decodeMimeWords(input = "") {
  const text = String(input ?? "");
  if (!text.includes("=?")) return text;
  const joined = text.replace(/(\?=)[ \t\r\n]+(?==\?)/g, "$1");
  return joined.replace(/=\?([^?]+)\?([bBqQ])\?([^?]*)\?=/g, (whole, charset, encoding, payload) => {
    try {
      const bytes = encoding.toLowerCase() === "b"
        ? Buffer.from(payload, "base64")
        : decodeQEncoding(payload);
      return decodeCharset(bytes, charset);
    } catch {
      return whole;
    }
  });
}

function removeComments(value = "") {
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

function splitAddressList(value = "") {
  const parts = [];
  let start = 0;
  let quoted = false;
  let escaped = false;
  let angle = 0;
  let comment = 0;
  const text = String(value ?? "");
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (comment > 0) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === "(") comment += 1;
      else if (ch === ")") comment -= 1;
      continue;
    }
    if (quoted) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === "\"") quoted = false;
      continue;
    }
    if (ch === "\"") quoted = true;
    else if (ch === "(") comment = 1;
    else if (ch === "<") angle += 1;
    else if (ch === ">" && angle > 0) angle -= 1;
    else if (ch === "," && angle === 0) {
      parts.push(text.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(text.slice(start));
  return parts.map((part) => part.trim()).filter(Boolean);
}

function parseSingleAddress(input) {
  const raw = cleanText(removeComments(String(input ?? "")));
  const angled = raw.match(/^(.*)<([^<>]+)>$/);
  const rawDisplay = angled ? angled[1].trim() : "";
  const displayName = rawDisplay
    .replace(/^["']+|["']+$/g, "")
    .replace(/\\(.)/g, "$1")
    .trim();
  const address = (angled ? angled[2] : raw).trim();
  const at = address.lastIndexOf("@");
  if (at <= 0 || at === address.length - 1) {
    return { displayName, address, local: "", domain: "" };
  }
  return {
    displayName,
    address,
    local: address.slice(0, at),
    domain: address.slice(at + 1).toLowerCase()
  };
}

export function parseAddressList(input = "") {
  const decoded = decodeMimeWords(input);
  return splitAddressList(decoded).map(parseSingleAddress);
}

export function parseAddress(input = "") {
  const list = parseAddressList(input);
  return list[0] ?? { displayName: "", address: "", local: "", domain: "" };
}

function adaptPunycode(delta, numPoints, firstTime) {
  let d = firstTime ? Math.floor(delta / 700) : delta >> 1;
  d += Math.floor(d / numPoints);
  let k = 0;
  while (d > ((36 - 1) * 26) >> 1) {
    d = Math.floor(d / 35);
    k += 36;
  }
  return Math.floor(k + (36 * d) / (d + 38));
}

function decodePunycodeLabel(encoded) {
  const output = [];
  const basicEnd = Math.max(0, encoded.lastIndexOf("-"));
  for (let i = 0; i < basicEnd; i += 1) output.push(encoded.charCodeAt(i));

  let n = 128;
  let i = 0;
  let bias = 72;

  for (let pos = basicEnd > 0 ? basicEnd + 1 : 0; pos < encoded.length;) {
    const previous = i;
    let weight = 1;
    for (let k = 36; ; k += 36) {
      if (pos >= encoded.length) throw new Error("invalid punycode");
      const code = encoded.charCodeAt(pos);
      pos += 1;
      const digit =
        code >= 48 && code <= 57 ? code - 22 :
        code >= 65 && code <= 90 ? code - 65 :
        code >= 97 && code <= 122 ? code - 97 : 36;
      if (digit >= 36) throw new Error("invalid punycode digit");
      i += digit * weight;
      const limit = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
      if (digit < limit) break;
      weight *= 36 - limit;
    }
    const length = output.length + 1;
    bias = adaptPunycode(i - previous, length, previous === 0);
    n += Math.floor(i / length);
    i %= length;
    output.splice(i, 0, n);
    i += 1;
  }

  return String.fromCodePoint(...output);
}

export function toUnicodeDomain(ascii) {
  return ascii
    .split(".")
    .map((label) => {
      if (!label.startsWith("xn--")) return label;
      try {
        return decodePunycodeLabel(label.slice(4));
      } catch {
        return label;
      }
    })
    .join(".");
}

export function parseDomain(input) {
  if (!input) return null;
  const raw = cleanText(input).toLowerCase().replace(/^www\./, "").replace(/\.+$/, "");
  if (!raw || raw.length > 253 || !raw.includes(".") || raw.includes("..")) return null;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(raw) || raw.includes(":") || raw.startsWith("[")) return null;

  let ascii;
  try {
    ascii = new URL(`https://${raw}`).hostname;
  } catch {
    return null;
  }
  if (!ascii || !/^[a-z0-9.-]+$/.test(ascii)) return null;

  const unicode = toUnicodeDomain(ascii);
  const labels = unicode.split(".").filter(Boolean);
  if (labels.length < 2) return null;

  const suffixLabels = PUBLIC_SUFFIXES.has(labels.slice(-2).join("."))
    ? labels.slice(-2)
    : labels.slice(-1);
  const suffixLen = suffixLabels.length;
  const rest = labels.slice(0, -suffixLen);
  const sld = rest[rest.length - 1] ?? "";
  if (!sld) return null;

  return {
    ascii,
    unicode,
    labels,
    sld,
    subLabels: labels.slice(0, -suffixLen - 1),
    publicSuffix: suffixLabels.join("."),
    registrable: `${sld}.${suffixLabels.join(".")}`,
    isPunycode: /(^|\.)xn--/.test(ascii)
  };
}

export function isSameOrSubdomain(domain, parent) {
  const child = typeof domain === "string" ? parseDomain(domain) : domain;
  const base = typeof parent === "string" ? parseDomain(parent) : parent;
  if (!child || !base) return false;
  return child.ascii === base.ascii || child.ascii.endsWith(`.${base.ascii}`);
}

export function isTrustedDomain(domain, trustedDomains = []) {
  const parsed = typeof domain === "string" ? parseDomain(domain) : domain;
  if (!parsed) return false;
  return trustedDomains.some((item) => {
    const target = typeof item === "string" ? parseDomain(item) : item;
    return Boolean(target && target.registrable === parsed.registrable);
  });
}

export function editDistance(a, b, max = 3) {
  if (a === b) return 0;
  if (Math.abs(a.length - b.length) > max) return max + 1;
  const dp = Array.from({ length: a.length + 1 }, () => new Array(b.length + 1).fill(0));
  for (let i = 0; i <= a.length; i += 1) dp[i][0] = i;
  for (let j = 0; j <= b.length; j += 1) dp[0][j] = j;

  for (let i = 1; i <= a.length; i += 1) {
    let rowMin = Infinity;
    for (let j = 1; j <= b.length; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let value = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        value = Math.min(value, dp[i - 2][j - 2] + 1);
      }
      dp[i][j] = value;
      rowMin = Math.min(rowMin, value);
    }
    if (rowMin > max) return max + 1;
  }
  return dp[a.length][b.length];
}

function brandKeywordMatch(sld, targetSldSkeleton) {
  const parts = sld.toLowerCase().split(/[-_.]+/).map(skeletonToken).filter(Boolean);
  if (parts.length >= 2) {
    const index = parts.indexOf(targetSldSkeleton);
    if (index >= 0 && parts.some((part, i) => i !== index && BRAND_TOKENS.has(part))) return true;
  }
  const joined = skeleton(sld);
  if (joined.startsWith(targetSldSkeleton) && joined.length > targetSldSkeleton.length) {
    if (BRAND_TOKENS.has(joined.slice(targetSldSkeleton.length))) return true;
  }
  if (joined.endsWith(targetSldSkeleton) && joined.length > targetSldSkeleton.length) {
    if (BRAND_TOKENS.has(joined.slice(0, joined.length - targetSldSkeleton.length))) return true;
  }
  return false;
}

function findLookalike(sender, targets) {
  let best = null;
  const take = (candidate) => {
    if (!best || candidate.severity > best.severity) { best = candidate; return; }
    if (candidate.severity === best.severity && candidate.confidence > best.confidence) best = candidate;
  };

  const senderSldSkeleton = skeleton(sender.sld);
  for (const target of targets) {
    const parsedTarget = parseDomain(target.domain);
    if (!parsedTarget || parsedTarget.registrable === sender.registrable) continue;
    const targetSldSkeleton = skeleton(parsedTarget.sld);
    if (!targetSldSkeleton) continue;

    const base = {
      target: parsedTarget.ascii,
      targetKind: target.kind,
      targetLabel: target.label
    };

    if (senderSldSkeleton === targetSldSkeleton) {
      if (sender.publicSuffix !== parsedTarget.publicSuffix) {
        take({ ...base, technique: "tld_swap", similarity: 0.9, severity: 82, confidence: 0.85 });
      } else if (sender.isPunycode) {
        take({ ...base, technique: "punycode", similarity: 0.95, severity: 95, confidence: 0.93 });
      } else if (/[^\x00-\x7F]/.test(sender.unicode)) {
        take({ ...base, technique: "homoglyph", similarity: 0.95, severity: 95, confidence: 0.95 });
      } else {
        take({ ...base, technique: "homoglyph", similarity: 0.95, severity: 94, confidence: 0.92 });
      }
      continue;
    }

    if (sender.subLabels.some((label) => label.toLowerCase().split(/[-_.]+/).map(skeletonToken).includes(targetSldSkeleton))) {
      take({ ...base, technique: "subdomain_brand", similarity: 0.88, severity: 86, confidence: 0.88 });
      continue;
    }

    if (brandKeywordMatch(sender.sld, targetSldSkeleton)) {
      take({ ...base, technique: "brand_keyword", similarity: 0.85, severity: 85, confidence: 0.86 });
      continue;
    }

    const dist = editDistance(senderSldSkeleton, targetSldSkeleton, 2);
    const maxLen = Math.max(senderSldSkeleton.length, targetSldSkeleton.length);
    const allowed = targetSldSkeleton.length >= 10 ? 2 : targetSldSkeleton.length >= 5 ? 1 : 0;
    if (dist > 0 && dist <= allowed) {
      take({
        ...base,
        technique: "typo",
        similarity: Math.max(0, 1 - dist / maxLen),
        severity: dist === 1 ? 86 : 78,
        confidence: dist === 1 ? 0.8 : 0.72
      });
    }
  }
  return best;
}

function matchBrand(displayName, brands) {
  const words = tokenize(displayName);
  const wordSkeletons = words.map(skeletonToken);
  for (const brand of brands) {
    for (const name of [brand.name, ...(brand.keywords ?? [])]) {
      const needle = tokenize(name);
      if (!needle.length) continue;
      const needleSkeletons = needle.map(skeletonToken);
      if (containsWindow(words, needle) || containsWindow(wordSkeletons, needleSkeletons)) return brand;
    }
  }
  return null;
}

function normalizeVip(entry) {
  if (!entry) return null;
  if (typeof entry === "string") {
    const parsed = parseAddress(entry);
    if (!parsed.displayName) return null;
    return {
      name: parsed.displayName,
      domain: parsed.domain ? parseDomain(parsed.domain)?.ascii ?? null : null,
      aliases: []
    };
  }
  if (!entry.name) return null;
  return {
    name: entry.name,
    domain: entry.domain ? parseDomain(entry.domain)?.ascii ?? null : null,
    aliases: entry.aliases ?? []
  };
}

function matchVip(displayName, vips) {
  const words = tokenize(displayName);
  const wordSkeletons = words.map(skeletonToken);
  if (!words.length) return null;

  for (const vip of vips) {
    for (const name of [vip.name, ...vip.aliases]) {
      const needle = tokenize(name);
      if (needle.length < 2) continue;
      const needleSkeletons = needle.map(skeletonToken);
      const matched = needle.filter((part) => words.includes(part)).length;
      const skeletonMatched = needleSkeletons.filter((part) => wordSkeletons.includes(part)).length;
      if (
        matched >= Math.ceil(needle.length * 0.75) ||
        skeletonMatched >= Math.ceil(needleSkeletons.length * 0.75)
      ) return vip;
    }
  }
  return null;
}

function detectRole(displayName) {
  const words = new Set(tokenize(displayName));
  if (!words.size) return null;
  for (const item of ROLE_KEYWORDS) {
    if (item.tokens.every((token) => words.has(token))) return item.role;
  }
  return null;
}

function makeSignal(id, title, severity, confidence, evidence, data = {}) {
  return {
    id,
    category: "identity",
    severity,
    confidence,
    title,
    evidence: evidence.length > 240 ? `${evidence.slice(0, 237)}...` : evidence,
    data,
    source: "local"
  };
}

const THRESHOLDS = {
  low: { high: 90, suspicious: 70, caution: 45 },
  medium: { high: 85, suspicious: 60, caution: 35 },
  high: { high: 80, suspicious: 55, caution: 30 }
};

export function scoreSignals(signals, options = {}) {
  const sorted = signals.filter((item) => item.severity > 0).sort((a, b) => b.severity - a.severity);
  if (!sorted.length) {
    return { score: 0, confidence: 0.9, bucket: "SAFE", action: "allow", signals: [], evidence: [] };
  }

  const top = sorted[0];
  const corroborating = sorted.slice(1).filter((item) => item.severity >= 50 && item.confidence >= 0.6).length;
  let score = top.severity + Math.min(15, corroborating * 5);
  if (options.trusted) score -= 20;
  score = Math.max(0, Math.min(100, Math.round(score)));

  const totalWeight = sorted.reduce((sum, item) => sum + item.severity, 0);
  const confidence = totalWeight > 0
    ? sorted.reduce((sum, item) => sum + item.severity * item.confidence, 0) / totalWeight
    : 0;

  const limit = THRESHOLDS[options.sensitivity ?? "medium"] ?? THRESHOLDS.medium;
  const bucket =
    score >= limit.high ? "HIGH" :
    score >= limit.suspicious ? "SUSPICIOUS" :
    score >= limit.caution ? "CAUTION" : "SAFE";

  const strongIdentity = sorted.some(
    (item) => item.category === "identity" && item.severity >= 90 && item.confidence >= 0.8
  );

  const action =
    bucket === "HIGH" && strongIdentity && confidence >= 0.8 ? "quarantine" :
    bucket === "HIGH" ? "protect" :
    bucket === "SUSPICIOUS" ? "protect" :
    bucket === "CAUTION" ? "warn" : "allow";

  return {
    score,
    confidence: Math.min(1, Math.max(0, confidence)),
    bucket,
    action,
    signals: sorted,
    evidence: sorted.map((item) => item.evidence).filter(Boolean).slice(0, 3)
  };
}

function buildTargets(ownDomain, trustedDomains, vips, brands, officialNames) {
  const targets = [];
  const seen = new Set();
  const add = (domain, kind, label) => {
    const parsed = parseDomain(domain);
    if (!parsed) return;
    const key = `${kind}:${parsed.ascii}`;
    if (seen.has(key)) return;
    seen.add(key);
    targets.push({ domain: parsed.ascii, kind, label });
  };

  if (ownDomain) add(ownDomain.ascii, "own", "your organization");
  for (const domain of trustedDomains) add(domain, "trusted");
  for (const vip of vips) if (vip.domain) add(vip.domain, "vip", vip.name);
  for (const brand of brands) {
    if (officialNames.has(brand.name)) continue;
    for (const domain of brand.domains) add(domain, "brand", brand.name);
  }
  return targets;
}

export function assessEmail(message = {}, options = {}) {
  const brands = options.brands ?? DEFAULT_BRANDS;
  const sensitivity = options.sensitivity ?? "medium";
  const ownDomain = parseDomain(options.ownDomain);
  const trustedDomains = (options.trustedDomains ?? []).map(parseDomain).filter(Boolean);
  const vips = (options.vips ?? []).map(normalizeVip).filter(Boolean);

  const fromDecoded = decodeMimeWords(message.from ?? "");
  const replyToDecoded = message.replyTo ? decodeMimeWords(message.replyTo) : "";
  const sender = parseSingleAddress(splitAddressList(fromDecoded)[0] ?? "");
  const senderDomain = parseDomain(sender.domain || "");
  const replyDomains = replyToDecoded
    ? splitAddressList(replyToDecoded)
        .map(parseSingleAddress)
        .map((item) => parseDomain(item.domain || ""))
        .filter(Boolean)
    : [];
  const officialBrands = senderDomain
    ? brands.filter((brand) => brand.domains.some((domain) => {
        const parsed = parseDomain(domain);
        return Boolean(parsed && parsed.registrable === senderDomain.registrable);
      }))
    : [];
  const officialNames = new Set(officialBrands.map((brand) => brand.name));
  const trustedDomainsAll = [...trustedDomains, ...(ownDomain ? [ownDomain] : [])];
  const trustedSender = isTrustedDomain(senderDomain, trustedDomainsAll) || officialBrands.length > 0;
  const mismatchedReplyDomain = senderDomain
    ? replyDomains.find((domain) => (
        domain.registrable !== senderDomain.registrable &&
        !isTrustedDomain(domain, trustedDomainsAll)
      ))
    : null;
  const targets = buildTargets(ownDomain, trustedDomains, vips, brands, officialNames);

  const signals = [];
  let domainMatch = null;
  let matchedVip = null;
  let matchedBrand = null;

  if (hasHidden(fromDecoded) || hasHidden(replyToDecoded)) {
    signals.push(makeSignal(
      "identity.hidden_unicode",
      "Hidden Unicode characters",
      70,
      0.95,
      "The sender name or address contains hidden or text-direction Unicode characters."
    ));
  }

  if (senderDomain && hasMixedScript(senderDomain.unicode)) {
    signals.push(makeSignal(
      "identity.mixed_script_domain",
      "Mixed-script domain",
      85,
      0.9,
      `The domain "${senderDomain.ascii}" mixes Latin and non-Latin characters.`,
      { senderDomain: senderDomain.ascii }
    ));
  }

  if (senderDomain) {
    domainMatch = findLookalike(senderDomain, targets);
    if (domainMatch) {
      const label = domainMatch.targetLabel
        ? `"${domainMatch.target}" (${domainMatch.targetLabel})`
        : `"${domainMatch.target}"`;
      const evidence =
        domainMatch.technique === "tld_swap" ? `Sender domain "${senderDomain.ascii}" uses a different top-level domain than ${label}.` :
        domainMatch.technique === "brand_keyword" ? `Sender domain "${senderDomain.ascii}" combines a trusted name with a service keyword, imitating ${label}.` :
        domainMatch.technique === "subdomain_brand" ? `Sender domain "${senderDomain.ascii}" puts a trusted name in a subdomain instead of the registered domain, imitating ${label}.` :
        domainMatch.technique === "typo" ? `Sender domain "${senderDomain.ascii}" is ${Math.round(domainMatch.similarity * 100)}% similar to ${label}.` :
        domainMatch.technique === "punycode" ? `Sender domain "${senderDomain.ascii}" uses an internationalized (punycode) name that resembles ${label}.` :
        `Sender domain "${senderDomain.ascii}" uses lookalike characters to imitate ${label}.`;

      signals.push(makeSignal(
        "identity.lookalike_domain",
        "Lookalike sender domain",
        domainMatch.severity,
        domainMatch.confidence,
        evidence,
        {
          technique: domainMatch.technique,
          target: domainMatch.target,
          targetKind: domainMatch.targetKind,
          similarity: Number(domainMatch.similarity.toFixed(3))
        }
      ));
    }
  }

  const vip = matchVip(sender.displayName, vips);
  if (vip) {
    const onVipDomain = vip.domain && senderDomain && isSameOrSubdomain(senderDomain, vip.domain);
    if (!onVipDomain && !trustedSender) {
      matchedVip = vip;
      signals.push(makeSignal(
        "identity.vip_impersonation",
        "VIP impersonation",
        95,
        0.9,
        `Display name matches VIP "${vip.name}", but the sender domain "${senderDomain?.ascii ?? "unknown"}" is not the VIP's domain.`,
        { vip: vip.name, vipDomain: vip.domain, senderDomain: senderDomain?.ascii ?? null }
      ));
    }
  }

  const role = vip ? null : detectRole(sender.displayName);
  if (role && !trustedSender) {
    signals.push(makeSignal(
      "identity.role_impersonation",
      "Executive role from external domain",
      75,
      0.7,
      `Sender presents as "${role}" but does not use a trusted organization domain.`,
      { role, senderDomain: senderDomain?.ascii ?? null }
    ));
  }

  const brand = matchBrand(sender.displayName, brands);
  if (brand && senderDomain && !trustedSender && !officialNames.has(brand.name)) {
    matchedBrand = brand;
    signals.push(makeSignal(
      "identity.display_name_spoof",
      "Brand impersonation",
      85,
      0.8,
      `Display name mentions "${brand.name}", but the sender domain "${senderDomain.ascii}" is not an official ${brand.name} domain.`,
      { brand: brand.name, officialDomains: brand.domains, senderDomain: senderDomain.ascii }
    ));
  }

  if (senderDomain && mismatchedReplyDomain) {
    signals.push(makeSignal(
      "identity.reply_to_mismatch",
      "Reply-To mismatch",
      60,
      0.7,
      `Reply-To domain "${mismatchedReplyDomain.ascii}" differs from the sender domain "${senderDomain.ascii}".`,
      { from: senderDomain.ascii, replyTo: mismatchedReplyDomain.ascii }
    ));
  }

  const result = scoreSignals(signals, { trusted: trustedSender, sensitivity });
  return {
    ...result,
    sender: sender.address,
    senderDomain: senderDomain?.ascii ?? null,
    matchedVip,
    matchedBrand,
    domainMatch
  };
}
