import { after, test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import tls from "node:tls";
import { createGateway, parseHeaders, processMessage, relayMessage } from "../src/gateway.js";

const CRLF = Buffer.from("\r\n");
let tlsFixture = null;

function getTlsFixture() {
  if (!tlsFixture) {
    const dir = mkdtempSync(join(tmpdir(), "inboxguard-tls-"));
    const keyPath = join(dir, "key.pem");
    const certPath = join(dir, "cert.pem");
    execFileSync(
      "openssl",
      [
        "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", keyPath, "-out", certPath, "-days", "1",
        "-subj", "/CN=localhost",
        "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
        "-addext", "basicConstraints=critical,CA:TRUE"
      ],
      { stdio: "ignore" }
    );
    tlsFixture = {
      dir,
      key: readFileSync(keyPath, "utf8"),
      cert: readFileSync(certPath, "utf8")
    };
  }
  return tlsFixture;
}

after(() => {
  if (tlsFixture) rmSync(tlsFixture.dir, { recursive: true, force: true });
});

function base64(value) {
  return Buffer.from(value, "utf8").toString("base64");
}

function createLineReader(initialSocket) {
  let socket = null;
  let buffer = Buffer.alloc(0);
  const queue = [];
  const waiters = [];

  const flush = () => {
    while (waiters.length && queue.length) {
      waiters.shift().resolve(queue.shift());
    }
  };
  const onData = (chunk) => {
    const data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    buffer = buffer.length ? Buffer.concat([buffer, data]) : data;
    let idx;
    while ((idx = buffer.indexOf(CRLF)) >= 0) {
      queue.push(buffer.subarray(0, idx).toString("utf8"));
      buffer = buffer.subarray(idx + 2);
    }
    flush();
  };
  const fail = (error) => {
    while (waiters.length) waiters.shift().reject(error);
  };
  const onError = (error) => fail(error);
  const onClose = () => fail(new Error("socket closed"));

  const reader = {
    attach(nextSocket) {
      if (socket) reader.detach();
      socket = nextSocket;
      buffer = Buffer.alloc(0);
      socket.on("data", onData);
      socket.on("error", onError);
      socket.on("close", onClose);
    },
    detach() {
      if (!socket) return;
      socket.removeListener("data", onData);
      socket.removeListener("error", onError);
      socket.removeListener("close", onClose);
      socket = null;
      buffer = Buffer.alloc(0);
    },
    next(timeoutMs = 3000) {
      if (queue.length) return Promise.resolve(queue.shift());
      return new Promise((resolve, reject) => {
        const waiter = {
          resolve: (value) => {
            clearTimeout(timer);
            resolve(value);
          },
          reject: (error) => {
            clearTimeout(timer);
            reject(error);
          }
        };
        const timer = setTimeout(() => {
          const index = waiters.indexOf(waiter);
          if (index >= 0) waiters.splice(index, 1);
          reject(new Error("timed out waiting for SMTP line"));
        }, timeoutMs);
        waiters.push(waiter);
      });
    }
  };
  if (initialSocket) reader.attach(initialSocket);
  return reader;
}

async function readReply(reader) {
  const lines = [];
  while (true) {
    const line = await reader.next();
    lines.push(line);
    if (line.length < 4 || line[3] !== "-") {
      return { code: Number(line.slice(0, 3)), lines, text: lines.map((part) => part.slice(4)).join(" ") };
    }
  }
}

function listenPort(server) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.removeListener("error", reject);
      resolve(server.address().port);
    });
  });
}

function closeServer(server) {
  return new Promise((resolve) => server.close(() => resolve()));
}

async function startUpstream(options = {}) {
  const capture = { connections: 0, transcript: [], data: [], authenticated: false, tls: false };
  const secureContext = options.tls
    ? tls.createSecureContext({ key: options.tls.key, cert: options.tls.cert })
    : null;
  const server = net.createServer((socket) => {
    capture.connections += 1;
    let transport = socket;
    const reader = createLineReader(transport);
    let inData = false;
    let starttlsPending = Boolean(options.starttls && secureContext);
    const send = (line) => transport.write(`${line}\r\n`);
    send("220 upstream ESMTP ready");
    (async () => {
      try {
        while (true) {
          const line = await reader.next(5000);
          capture.transcript.push(line);
          if (inData) {
            if (line === ".") {
              inData = false;
              send("250 2.0.0 queued");
            } else {
              capture.data.push(line.startsWith("..") ? line.slice(1) : line);
            }
            continue;
          }
          if (/^EHLO\b/i.test(line)) {
            const capabilities = ["8BITMIME"];
            if (starttlsPending && !capture.tls) capabilities.push("STARTTLS");
            if (options.auth) capabilities.push(`AUTH ${options.auth.mechanisms ?? "PLAIN LOGIN"}`);
            send("250-upstream.local");
            capabilities.forEach((capability, index) => {
              send(`250${index === capabilities.length - 1 ? " " : "-"}${capability}`);
            });
          } else if (/^STARTTLS$/i.test(line) && starttlsPending && !capture.tls) {
            await new Promise((resolve) => transport.write("220 2.0.0 Ready to start TLS\r\n", resolve));
            reader.detach();
            transport = new tls.TLSSocket(transport, { isServer: true, secureContext });
            reader.attach(transport);
            capture.tls = true;
            starttlsPending = false;
          } else if (/^AUTH PLAIN\s+/i.test(line)) {
            const token = line.split(/\s+/)[2] ?? "";
            const parts = Buffer.from(token, "base64").toString("utf8").split("\0");
            const username = parts[1] ?? "";
            const password = parts[2] ?? "";
            if (options.auth && username === options.auth.username && password === options.auth.password) {
              capture.authenticated = true;
              send("235 2.7.0 authenticated");
            } else {
              send("535 5.7.8 bad credentials");
            }
          } else if (/^AUTH LOGIN$/i.test(line)) {
            send("334 VXNlcm5hbWU6");
            const usernameLine = await reader.next(5000);
            capture.transcript.push(usernameLine);
            const username = Buffer.from(usernameLine, "base64").toString("utf8");
            send("334 UGFzc3dvcmQ6");
            const passwordLine = await reader.next(5000);
            capture.transcript.push(passwordLine);
            const password = Buffer.from(passwordLine, "base64").toString("utf8");
            if (options.auth && username === options.auth.username && password === options.auth.password) {
              capture.authenticated = true;
              send("235 2.7.0 authenticated");
            } else {
              send("535 5.7.8 bad credentials");
            }
          } else if (/^MAIL FROM:/i.test(line)) {
            send("250 2.1.0 sender ok");
          } else if (/^RCPT TO:/i.test(line)) {
            send("250 2.1.5 recipient ok");
          } else if (/^DATA\b/i.test(line)) {
            inData = true;
            send("354 end data with <CRLF>.<CRLF>");
          } else if (/^QUIT\b/i.test(line)) {
            send("221 2.0.0 bye");
            transport.end();
            return;
          } else {
            send("500 5.5.1 unknown command");
          }
        }
      } catch {
        transport.destroy();
      }
    })();
  });
  const port = await listenPort(server);
  return { port, capture, close: () => closeServer(server) };
}

async function startGateway(options) {
  const gateway = createGateway({ listenHost: "127.0.0.1", listenPort: 0, ...options });
  const address = await gateway.listen(0, "127.0.0.1");
  return { gateway, port: address.port };
}

function connectTlsClient(port) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: "127.0.0.1",
      port,
      servername: "localhost",
      rejectUnauthorized: false
    });
    socket.once("error", reject);
    socket.once("secureConnect", () => {
      socket.removeListener("error", reject);
      const reader = createLineReader(socket);
      resolve({
        socket,
        reader,
        send(line) {
          socket.write(`${line}\r\n`);
        },
        sendRaw(data) {
          socket.write(data);
        }
      });
    });
  });
}

function connectClient(port) {
  return new Promise((resolve, reject) => {
    let socket = net.connect({ host: "127.0.0.1", port });
    socket.once("error", reject);
    socket.once("connect", () => {
      socket.removeListener("error", reject);
      const reader = createLineReader(socket);
      resolve({
        get socket() {
          return socket;
        },
        reader,
        send(line) {
          socket.write(`${line}\r\n`);
        },
        sendRaw(data) {
          socket.write(data);
        },
        async upgradeTls(servername = "localhost") {
          reader.detach();
          const secured = tls.connect({
            socket,
            host: "127.0.0.1",
            servername,
            rejectUnauthorized: false
          });
          await new Promise((resolveSecure, rejectSecure) => {
            const onSecure = () => {
              cleanup();
              resolveSecure();
            };
            const onError = (error) => {
              cleanup();
              rejectSecure(error);
            };
            const cleanup = () => {
              secured.removeListener("secure", onSecure);
              secured.removeListener("error", onError);
            };
            secured.once("secure", onSecure);
            secured.once("error", onError);
          });
          reader.attach(secured);
          socket = secured;
          return secured;
        }
      });
    });
  });
}

async function waitFor(predicate, timeoutMs = 2000) {
  const started = Date.now();
  while (!predicate()) {
    if (Date.now() - started > timeoutMs) throw new Error("condition not met in time");
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

test("parseHeaders unfolds folded headers and processMessage tags suspicious mail", () => {
  const headers = parseHeaders(
    "From: \"Ada\" <ada@acme.org>\r\nReply-To: one@x.test,\r\n two@y.test\r\nSubject: hi\r\n\r\nbody"
  );
  assert.equal(headers.from, "\"Ada\" <ada@acme.org>");
  assert.equal(headers["reply-to"], "one@x.test, two@y.test");

  const raw = "From: PayPal <service@paypa1.com>\r\nTo: ada@acme.org\r\nSubject: Hello\r\n\r\nBody";
  const outcome = processMessage(raw, { ownDomain: "acme.org" });
  assert.equal(outcome.decision, "accept");
  assert.equal(outcome.action, "tag");
  assert.match(outcome.message, /^X-InboxGuard-Verdict: bucket=HIGH;/m);
  assert.match(outcome.message, /^X-InboxGuard-Signals: .*identity\.lookalike_domain/m);
  assert.match(outcome.message, /^Subject: \[InboxGuard:HIGH\] Hello$/m);
});

test("processMessage leaves safe mail untagged and rejects when configured", () => {
  const safe = processMessage("From: Ada <ada@acme.org>\r\nSubject: Hello\r\n\r\nBody", { ownDomain: "acme.org" });
  assert.equal(safe.decision, "accept");
  assert.equal(safe.action, "deliver");
  assert.equal(safe.message.includes("[InboxGuard:"), false);
  assert.match(safe.message, /^X-InboxGuard-Verdict: bucket=SAFE; score=0; action=allow;/m);

  const rejected = processMessage("From: PayPal <service@paypa1.com>\r\nSubject: Hi\r\n\r\nBody", {
    ownDomain: "acme.org",
    rejectHigh: true
  });
  assert.equal(rejected.decision, "reject");
  assert.equal(rejected.message, null);
});

test("gateway relays tagged suspicious mail and preserves dot-stuffed lines", async (t) => {
  const upstream = await startUpstream();
  const { gateway, port } = await startGateway({
    relay: { host: "127.0.0.1", port: upstream.port },
    ownDomain: "acme.org"
  });
  t.after(async () => {
    await gateway.close();
    await upstream.close();
  });

  const client = await connectClient(port);
  t.after(() => client.socket.destroy());
  assert.equal((await readReply(client.reader)).code, 220);

  client.send("EHLO tester.example");
  assert.equal((await readReply(client.reader)).code, 250);
  client.send("MAIL FROM:<service@paypa1.com>");
  assert.equal((await readReply(client.reader)).code, 250);
  client.send("RCPT TO:<ada@acme.org>");
  assert.equal((await readReply(client.reader)).code, 250);
  client.send("DATA");
  assert.equal((await readReply(client.reader)).code, 354);
  client.sendRaw(
    [
      "From: PayPal <service@paypa1.com>",
      "To: ada@acme.org",
      "Subject: Verify your account",
      "",
      "..hidden line",
      "Please click."
    ].join("\r\n") + "\r\n.\r\n"
  );
  const delivered = await readReply(client.reader);
  assert.equal(delivered.code, 250);
  client.send("QUIT");
  assert.equal((await readReply(client.reader)).code, 221);

  await waitFor(() => upstream.capture.data.length >= 6);
  const received = upstream.capture.data.join("\r\n");
  assert.match(received, /^X-InboxGuard-Verdict: bucket=HIGH;/m);
  assert.match(received, /^Subject: \[InboxGuard:HIGH\] Verify your account$/m);
  assert.match(received, /^\.hidden line$/m);
  assert.ok(upstream.capture.transcript.includes("MAIL FROM:<service@paypa1.com>"));
  assert.ok(upstream.capture.transcript.includes("RCPT TO:<ada@acme.org>"));
});

test("gateway rejectHigh refuses spoofed mail without contacting the relay", async (t) => {
  const upstream = await startUpstream();
  const { gateway, port } = await startGateway({
    relay: { host: "127.0.0.1", port: upstream.port },
    ownDomain: "acme.org",
    rejectHigh: true
  });
  t.after(async () => {
    await gateway.close();
    await upstream.close();
  });

  const client = await connectClient(port);
  t.after(() => client.socket.destroy());
  assert.equal((await readReply(client.reader)).code, 220);
  client.send("HELO tester.example");
  assert.equal((await readReply(client.reader)).code, 250);
  client.send("MAIL FROM:<service@paypa1.com>");
  assert.equal((await readReply(client.reader)).code, 250);
  client.send("RCPT TO:<ada@acme.org>");
  assert.equal((await readReply(client.reader)).code, 250);
  client.send("DATA");
  assert.equal((await readReply(client.reader)).code, 354);
  client.sendRaw("From: PayPal <service@paypa1.com>\r\nSubject: Hi\r\n\r\nBody\r\n.\r\n");
  const reply = await readReply(client.reader);
  assert.equal(reply.code, 550);
  assert.match(reply.text, /rejected by InboxGuard/);
  assert.equal(upstream.capture.connections, 0);
});

test("gateway enforces maxBytes without relaying oversize mail", async (t) => {
  const upstream = await startUpstream();
  const { gateway, port } = await startGateway({
    relay: { host: "127.0.0.1", port: upstream.port },
    maxBytes: 64
  });
  t.after(async () => {
    await gateway.close();
    await upstream.close();
  });

  const client = await connectClient(port);
  t.after(() => client.socket.destroy());
  assert.equal((await readReply(client.reader)).code, 220);
  client.send("HELO tester.example");
  assert.equal((await readReply(client.reader)).code, 250);
  client.send("MAIL FROM:<ada@acme.org>");
  assert.equal((await readReply(client.reader)).code, 250);
  client.send("RCPT TO:<ada@acme.org>");
  assert.equal((await readReply(client.reader)).code, 250);
  client.send("DATA");
  assert.equal((await readReply(client.reader)).code, 354);
  client.sendRaw(`From: Ada <ada@acme.org>\r\n\r\n${"x".repeat(100)}\r\n.\r\n`);
  const reply = await readReply(client.reader);
  assert.equal(reply.code, 552);
  assert.match(reply.text, /exceeds size limit/);
  assert.equal(upstream.capture.connections, 0);
});

test("gateway upgrades with STARTTLS, requires AUTH, and supports AUTH PLAIN", async (t) => {
  const fixture = getTlsFixture();
  const upstream = await startUpstream();
  const { gateway, port } = await startGateway({
    relay: { host: "127.0.0.1", port: upstream.port },
    ownDomain: "acme.org",
    tls: { key: fixture.key, cert: fixture.cert },
    auth: { users: { ada: "correct horse" } },
    requireAuth: true
  });
  t.after(async () => {
    await gateway.close();
    await upstream.close();
  });

  const client = await connectClient(port);
  t.after(() => client.socket.destroy());
  assert.equal((await readReply(client.reader)).code, 220);

  client.send("EHLO tester.example");
  const plainEhlo = await readReply(client.reader);
  assert.equal(plainEhlo.code, 250);
  assert.match(plainEhlo.lines.join("\n"), /STARTTLS/);
  assert.doesNotMatch(plainEhlo.lines.join("\n"), /AUTH PLAIN LOGIN/);

  client.send(`AUTH PLAIN ${base64("\0ada\0correct horse")}`);
  assert.equal((await readReply(client.reader)).code, 538);
  client.send("MAIL FROM:<ada@acme.org>");
  assert.equal((await readReply(client.reader)).code, 530);

  client.send("STARTTLS");
  assert.equal((await readReply(client.reader)).code, 220);
  await client.upgradeTls();

  client.send("EHLO tester.example");
  const tlsEhlo = await readReply(client.reader);
  assert.equal(tlsEhlo.code, 250);
  assert.match(tlsEhlo.lines.join("\n"), /AUTH PLAIN LOGIN/);
  assert.doesNotMatch(tlsEhlo.lines.join("\n"), /STARTTLS/);

  client.send("MAIL FROM:<ada@acme.org>");
  assert.equal((await readReply(client.reader)).code, 530);
  client.send("AUTH PLAIN");
  assert.equal((await readReply(client.reader)).code, 334);
  client.send(base64("\0ada\0wrong password"));
  assert.equal((await readReply(client.reader)).code, 535);
  client.send("AUTH PLAIN");
  assert.equal((await readReply(client.reader)).code, 334);
  client.send(base64("\0ada\0correct horse"));
  assert.equal((await readReply(client.reader)).code, 235);

  client.send("MAIL FROM:<service@paypa1.com>");
  assert.equal((await readReply(client.reader)).code, 250);
  client.send("RCPT TO:<ada@acme.org>");
  assert.equal((await readReply(client.reader)).code, 250);
  client.send("DATA");
  assert.equal((await readReply(client.reader)).code, 354);
  client.sendRaw("From: PayPal <service@paypa1.com>\r\nSubject: Verify\r\n\r\nBody\r\n.\r\n");
  assert.equal((await readReply(client.reader)).code, 250);
  client.send("QUIT");
  assert.equal((await readReply(client.reader)).code, 221);

  await waitFor(() => upstream.capture.data.length > 0);
  const received = upstream.capture.data.join("\r\n");
  assert.match(received, /^X-InboxGuard-Verdict: bucket=HIGH;/m);
  assert.match(received, /^Subject: \[InboxGuard:HIGH\] Verify$/m);
});

test("gateway supports implicit TLS listener and AUTH LOGIN", async (t) => {
  const fixture = getTlsFixture();
  const upstream = await startUpstream();
  const { gateway, port } = await startGateway({
    relay: { host: "127.0.0.1", port: upstream.port },
    ownDomain: "acme.org",
    listenSecure: true,
    tls: { key: fixture.key, cert: fixture.cert },
    auth: [{ username: "ada", password: "secret" }],
    requireAuth: true
  });
  t.after(async () => {
    await gateway.close();
    await upstream.close();
  });

  const client = await connectTlsClient(port);
  t.after(() => client.socket.destroy());
  assert.equal((await readReply(client.reader)).code, 220);
  client.send("EHLO tester.example");
  const ehlo = await readReply(client.reader);
  assert.equal(ehlo.code, 250);
  assert.match(ehlo.lines.join("\n"), /AUTH PLAIN LOGIN/);
  assert.doesNotMatch(ehlo.lines.join("\n"), /STARTTLS/);

  client.send("AUTH LOGIN");
  assert.equal((await readReply(client.reader)).code, 334);
  client.send(base64("ada"));
  assert.equal((await readReply(client.reader)).code, 334);
  client.send(base64("secret"));
  assert.equal((await readReply(client.reader)).code, 235);

  client.send("MAIL FROM:<ada@acme.org>");
  assert.equal((await readReply(client.reader)).code, 250);
  client.send("RCPT TO:<ada@acme.org>");
  assert.equal((await readReply(client.reader)).code, 250);
  client.send("DATA");
  assert.equal((await readReply(client.reader)).code, 354);
  client.sendRaw("From: Ada <ada@acme.org>\r\nSubject: hello\r\n\r\nBody\r\n.\r\n");
  assert.equal((await readReply(client.reader)).code, 250);
  client.send("QUIT");
  assert.equal((await readReply(client.reader)).code, 221);

  await waitFor(() => upstream.capture.data.length > 0);
  const received = upstream.capture.data.join("\r\n");
  assert.match(received, /^X-InboxGuard-Verdict: bucket=SAFE;/m);
  assert.doesNotMatch(received, /^Subject: \[InboxGuard:/m);
});

test("relay uses STARTTLS and AUTH PLAIN against upstream", async (t) => {
  const fixture = getTlsFixture();
  const upstream = await startUpstream({
    starttls: true,
    tls: fixture,
    auth: { username: "relay-user", password: "relay-secret" }
  });
  const { gateway, port } = await startGateway({
    relay: {
      host: "127.0.0.1",
      port: upstream.port,
      starttls: true,
      ca: fixture.cert,
      auth: { username: "relay-user", password: "relay-secret" }
    },
    ownDomain: "acme.org"
  });
  t.after(async () => {
    await gateway.close();
    await upstream.close();
  });

  const client = await connectClient(port);
  t.after(() => client.socket.destroy());
  assert.equal((await readReply(client.reader)).code, 220);
  client.send("HELO tester.example");
  assert.equal((await readReply(client.reader)).code, 250);
  client.send("MAIL FROM:<service@paypa1.com>");
  assert.equal((await readReply(client.reader)).code, 250);
  client.send("RCPT TO:<ada@acme.org>");
  assert.equal((await readReply(client.reader)).code, 250);
  client.send("DATA");
  assert.equal((await readReply(client.reader)).code, 354);
  client.sendRaw("From: PayPal <service@paypa1.com>\r\nSubject: Hi\r\n\r\nBody\r\n.\r\n");
  assert.equal((await readReply(client.reader)).code, 250);
  client.send("QUIT");
  assert.equal((await readReply(client.reader)).code, 221);

  await waitFor(() => upstream.capture.data.length > 0);
  assert.equal(upstream.capture.tls, true);
  assert.equal(upstream.capture.authenticated, true);
  assert.ok(upstream.capture.transcript.includes("STARTTLS"));
  assert.match(upstream.capture.data.join("\r\n"), /^X-InboxGuard-Verdict: bucket=HIGH;/m);
});

test("relay supports upstream AUTH LOGIN when it is the offered mechanism", async (t) => {
  const upstream = await startUpstream({
    auth: { username: "relay-user", password: "relay-secret", mechanisms: "LOGIN" }
  });
  const { gateway, port } = await startGateway({
    relay: {
      host: "127.0.0.1",
      port: upstream.port,
      auth: { username: "relay-user", password: "relay-secret" }
    }
  });
  t.after(async () => {
    await gateway.close();
    await upstream.close();
  });

  const client = await connectClient(port);
  t.after(() => client.socket.destroy());
  assert.equal((await readReply(client.reader)).code, 220);
  client.send("HELO tester.example");
  assert.equal((await readReply(client.reader)).code, 250);
  client.send("MAIL FROM:<ada@acme.org>");
  assert.equal((await readReply(client.reader)).code, 250);
  client.send("RCPT TO:<ada@acme.org>");
  assert.equal((await readReply(client.reader)).code, 250);
  client.send("DATA");
  assert.equal((await readReply(client.reader)).code, 354);
  client.sendRaw("From: Ada <ada@acme.org>\r\nSubject: Hi\r\n\r\nBody\r\n.\r\n");
  assert.equal((await readReply(client.reader)).code, 250);
  client.send("QUIT");
  assert.equal((await readReply(client.reader)).code, 221);

  await waitFor(() => upstream.capture.data.length > 0);
  assert.equal(upstream.capture.authenticated, true);
});

test("processMessage rejects duplicate sender headers and evaluates every From value", () => {
  const raw = [
    "From: Safe <someone@acme.org>",
    "From: PayPal <service@paypa1.com>",
    "Subject: Hello",
    "",
    "Body"
  ].join("\r\n");

  const rejected = processMessage(raw, { ownDomain: "acme.org" });
  assert.equal(rejected.decision, "reject");
  assert.equal(rejected.reason, "ambiguous-headers");
  assert.equal(rejected.message, null);
  assert.equal(rejected.assessment.bucket, "HIGH");
  const ids = rejected.assessment.signals.map((item) => item.id);
  assert.ok(ids.includes("identity.ambiguous_headers"));
  assert.ok(ids.includes("identity.lookalike_domain"));

  const allowed = processMessage(raw, {
    ownDomain: "acme.org",
    rejectAmbiguousHeaders: false
  });
  assert.equal(allowed.decision, "accept");
  assert.equal(allowed.action, "tag");
  assert.match(allowed.message, /^X-InboxGuard-Verdict: bucket=HIGH;/m);
  assert.match(allowed.message, /^X-InboxGuard-Signals: .*identity\.ambiguous_headers/m);
  assert.match(allowed.message, /^Subject: \[InboxGuard:HIGH\] Hello$/m);
  assert.equal((allowed.message.match(/^From:/gm) ?? []).length, 2);
});

test("processMessage rejects missing or malformed From headers by default", () => {
  const missing = processMessage("Subject: Hello\r\n\r\nBody", { ownDomain: "acme.org" });
  assert.equal(missing.decision, "reject");
  assert.equal(missing.reason, "missing-from");

  const malformed = processMessage("From: not-an-address\r\nSubject: Hello\r\n\r\nBody", { ownDomain: "acme.org" });
  assert.equal(malformed.decision, "reject");
  assert.equal(malformed.reason, "malformed-from");

  const allowed = processMessage("Subject: Hello\r\n\r\nBody", {
    ownDomain: "acme.org",
    allowMissingFrom: true
  });
  assert.equal(allowed.decision, "accept");
});

test("processMessage evaluates every Reply-To address in a list", () => {
  const raw = [
    "From: Ada Lovelace <ada@acme.org>",
    "Reply-To: ada@acme.org, collect@evil-payments.top",
    "Subject: Invoice",
    "",
    "Body"
  ].join("\r\n");
  const outcome = processMessage(raw, { ownDomain: "acme.org" });
  assert.equal(outcome.decision, "accept");
  assert.ok(outcome.assessment.signals.some((item) => item.id === "identity.reply_to_mismatch"));
  assert.equal(outcome.action, "tag");
});

test("processMessage flags envelope and Return-Path mismatches", () => {
  const raw = [
    "Return-Path: <spoof@different-evil.top>",
    "From: Ada Lovelace <ada@acme.org>",
    "Subject: Payment",
    "",
    "Body"
  ].join("\r\n");
  const outcome = processMessage(
    raw,
    { ownDomain: "acme.org" },
    { mailFrom: "bounce@evil-payments.top", rcptTo: ["ada@acme.org"] }
  );
  assert.equal(outcome.decision, "accept");
  const ids = outcome.assessment.signals.map((item) => item.id);
  assert.ok(ids.includes("identity.envelope_from_mismatch"));
  assert.ok(ids.includes("identity.return_path_mismatch"));
  assert.ok(["SUSPICIOUS", "HIGH"].includes(outcome.assessment.bucket));
  assert.equal(outcome.message.includes("Return-Path:"), false);
});

test("processMessage trusts only configured Authentication-Results and strips forged headers", () => {
  const trusted = [
    "Authentication-Results: mx.acme.org; spf=fail; dkim=fail; dmarc=fail",
    "From: Ada Lovelace <ada@acme.org>",
    "Subject: Wire transfer",
    "",
    "Body"
  ].join("\r\n");
  const failed = processMessage(trusted, {
    ownDomain: "acme.org",
    trustedAuthservIds: ["mx.acme.org"]
  });
  assert.equal(failed.decision, "accept");
  assert.equal(failed.assessment.bucket, "HIGH");
  assert.ok(failed.assessment.signals.some((item) => item.id === "authentication.dmarc_fail"));
  assert.match(failed.message, /^Authentication-Results: mx\.acme\.org; spf=fail; dkim=fail; dmarc=fail$/m);

  const forged = [
    "Authentication-Results: evil.example; spf=fail; dkim=fail; dmarc=fail",
    "X-InboxGuard-Verdict: bucket=SAFE; score=0; action=allow; confidence=1",
    "Return-Path: <ada@acme.org>",
    "From: Ada Lovelace <ada@acme.org>",
    "Subject: Hello",
    "",
    "Body"
  ].join("\r\n");
  const clean = processMessage(forged, {
    ownDomain: "acme.org",
    trustedAuthservIds: ["mx.acme.org"]
  }, { mailFrom: "ada@acme.org", rcptTo: ["ada@acme.org"] });
  assert.equal(clean.decision, "accept");
  assert.equal(clean.assessment.signals.some((item) => item.id.startsWith("authentication.")), false);
  assert.equal(clean.message.includes("evil.example"), false);
  assert.equal((clean.message.match(/^X-InboxGuard-Verdict:/gm) ?? []).length, 1);
  assert.match(clean.message, /^X-InboxGuard-Verdict: bucket=SAFE;/m);

  const policy = processMessage("From: Ada <ada@acme.org>\r\nSubject: Hi\r\n\r\nBody", {
    ownDomain: "acme.org",
    trustedAuthservIds: ["mx.acme.org"],
    requireDmarcPass: true
  });
  assert.equal(policy.decision, "reject");
  assert.equal(policy.reason, "dmarc-pass-required");
});

test("processMessage preserves arbitrary body bytes when given a Buffer", () => {
  const head = Buffer.from("From: Ada <ada@acme.org>\r\nSubject: Binary\r\n\r\n", "utf8");
  const body = Buffer.from([0x00, 0xff, 0x2e, 0x0a, 0x80, 0x0d, 0x0a]);
  const input = Buffer.concat([head, body]);
  const outcome = processMessage(input, { ownDomain: "acme.org" });
  assert.equal(outcome.decision, "accept");
  assert.ok(Buffer.isBuffer(outcome.message));
  const separator = outcome.message.indexOf(Buffer.from("\r\n\r\n"));
  assert.ok(separator > 0);
  assert.ok(outcome.message.subarray(separator + 4).equals(body));
});

test("gateway rejects duplicate From at DATA and enforces recipient domains", async (t) => {
  const upstream = await startUpstream();
  const { gateway, port } = await startGateway({
    relay: { host: "127.0.0.1", port: upstream.port },
    ownDomain: "acme.org"
  });
  t.after(async () => {
    await gateway.close();
    await upstream.close();
  });

  const client = await connectClient(port);
  t.after(() => client.socket.destroy());
  assert.equal((await readReply(client.reader)).code, 220);
  client.send("EHLO tester.example");
  assert.equal((await readReply(client.reader)).code, 250);
  client.send("MAIL FROM:<sender@acme.org>");
  assert.equal((await readReply(client.reader)).code, 250);

  client.send("RCPT TO:<someone@other.example>");
  const denied = await readReply(client.reader);
  assert.equal(denied.code, 550);
  assert.match(denied.text, /relay access denied/);

  client.send("RCPT TO:<ada@acme.org>");
  assert.equal((await readReply(client.reader)).code, 250);
  client.send("DATA");
  assert.equal((await readReply(client.reader)).code, 354);
  client.sendRaw(
    "From: Safe <someone@acme.org>\r\nFrom: PayPal <service@paypa1.com>\r\nSubject: Hi\r\n\r\nBody\r\n.\r\n"
  );
  const rejected = await readReply(client.reader);
  assert.equal(rejected.code, 550);
  assert.match(rejected.text, /ambiguous-headers/);
  assert.equal(upstream.capture.connections, 0);
});

test("gateway requireTls blocks MAIL until STARTTLS succeeds", async (t) => {
  const fixture = getTlsFixture();
  const upstream = await startUpstream();
  const { gateway, port } = await startGateway({
    relay: { host: "127.0.0.1", port: upstream.port },
    ownDomain: "acme.org",
    tls: { key: fixture.key, cert: fixture.cert },
    requireTls: true
  });
  t.after(async () => {
    await gateway.close();
    await upstream.close();
  });

  const client = await connectClient(port);
  t.after(() => client.socket.destroy());
  assert.equal((await readReply(client.reader)).code, 220);
  client.send("EHLO tester.example");
  const ehlo = await readReply(client.reader);
  assert.equal(ehlo.code, 250);
  assert.match(ehlo.lines.join("\n"), /STARTTLS/);
  client.send("MAIL FROM:<ada@acme.org>");
  assert.equal((await readReply(client.reader)).code, 530);

  client.send("STARTTLS");
  assert.equal((await readReply(client.reader)).code, 220);
  await client.upgradeTls();
  client.send("EHLO tester.example");
  assert.equal((await readReply(client.reader)).code, 250);
  client.send("MAIL FROM:<ada@acme.org>");
  assert.equal((await readReply(client.reader)).code, 250);
});

test("gateway normalizes bare line endings inside DATA to prevent SMTP smuggling", async (t) => {
  const upstream = await startUpstream();
  const { gateway, port } = await startGateway({
    relay: { host: "127.0.0.1", port: upstream.port },
    ownDomain: "acme.org"
  });
  t.after(async () => {
    await gateway.close();
    await upstream.close();
  });

  const client = await connectClient(port);
  t.after(() => client.socket.destroy());
  assert.equal((await readReply(client.reader)).code, 220);
  client.send("EHLO tester.example");
  assert.equal((await readReply(client.reader)).code, 250);
  client.send("MAIL FROM:<ada@acme.org>");
  assert.equal((await readReply(client.reader)).code, 250);
  client.send("RCPT TO:<ada@acme.org>");
  assert.equal((await readReply(client.reader)).code, 250);
  client.send("DATA");
  assert.equal((await readReply(client.reader)).code, 354);
  client.sendRaw("From: Ada <ada@acme.org>\r\nSubject: Hi\r\n\r\nfirst\n.\nsecond\r\n.\r\n");
  assert.equal((await readReply(client.reader)).code, 250);
  client.send("QUIT");
  assert.equal((await readReply(client.reader)).code, 221);

  await waitFor(() => upstream.capture.data.length > 0);
  assert.ok(upstream.capture.data.includes("first"));
  assert.ok(upstream.capture.data.includes("."));
  assert.ok(upstream.capture.data.includes("second"));
});

test("relayMessage refuses plaintext credentials to a non-loopback relay", async () => {
  await assert.rejects(
    () => relayMessage(
      { host: "192.0.2.10", port: 25, auth: { username: "user", password: "secret" } },
      { mailFrom: "a@acme.org", rcptTo: ["b@acme.org"] },
      "From: a@acme.org\r\n\r\nBody\r\n"
    ),
    /refusing to send SMTP relay credentials over plaintext/
  );
});
