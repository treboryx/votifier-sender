// Protocol tests against in-process fake Votifier servers. Run with `yarn test` (builds first).
const test = require("node:test");
const assert = require("node:assert");
const net = require("node:net");
const crypto = require("node:crypto");
const { parse_key, read_request, send_vote } = require("../dist/votifier");

const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const KEY = publicKey.export({ type: "spki", format: "der" }).toString("base64");
const TOKEN = "lbgvss0v803jvr02mpabt1j8jg";

/**
 * A fake Votifier listener. `greeting` is what it sends on connect (null for none); it records what it got.
 * v1: decrypts the 256-byte block. v2: checks the frame, the challenge and the HMAC, and answers like NuVotifier.
 */
const fake_server = ({ greeting = "VOTIFIER 2 challenge123", token = TOKEN, v1_reply = null, v2_silent_on_error = false } = {}) =>
  new Promise((resolve) => {
    const votes = [];
    const server = net.createServer((socket) => {
      if (greeting !== null) socket.write(`${greeting}\n`);
      let buf = Buffer.alloc(0);
      socket.on("data", (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        if (buf.length >= 2 && buf.readUInt16BE(0) === 0x733a) {
          if (buf.length < 4 || buf.length < 4 + buf.readUInt16BE(2)) return;
          const message = JSON.parse(buf.subarray(4, 4 + buf.readUInt16BE(2)).toString("utf8"));
          const payload = JSON.parse(message.payload);
          const expected = crypto.createHmac("sha256", token).update(message.payload).digest("base64");
          if (message.signature !== expected || payload.challenge !== greeting.split(" ")[2]) {
            if (v2_silent_on_error) return socket.destroy();
            return socket.end(`${JSON.stringify({ status: "error", cause: "CorruptedFrameException", error: "Signature is not valid (invalid token?)" })}\r\n`);
          }
          votes.push({ protocol: "v2", ...payload });
          return socket.end('{"status":"ok"}\r\n');
        }
        if (buf.length >= 256) {
          const lines = crypto
            .privateDecrypt({ key: privateKey, padding: crypto.constants.RSA_PKCS1_PADDING }, buf.subarray(0, 256))
            .toString("utf8")
            .split("\n");
          votes.push({ protocol: "v1", serviceName: lines[1], username: lines[2], address: lines[3], timestamp: lines[4] });
          if (v1_reply) socket.end(`${v1_reply}\r\n`);
          else socket.end();
        }
      });
      socket.on("error", () => {});
    });
    server.listen(0, "127.0.0.1", () => resolve({ port: server.address().port, votes, close: () => server.close() }));
  });

const vote = (port, key, extra = {}) =>
  send_vote({ key, host: "127.0.0.1", port, service: "https://example.com/", username: "Notch", address: "1.2.3.4", timestamp: 1700000000000, timeoutMs: 4000, ...extra });

test("parse_key reads every shape an RSA key is pasted in, and a token", () => {
  const wrapped = KEY.match(/.{1,64}/g).join("\n");
  for (const shape of [
    KEY,
    wrapped,
    `-----BEGIN PUBLIC KEY-----\n${wrapped}\n-----END PUBLIC KEY-----\n`,
    `\r\n  ${wrapped.replace(/\n/g, "\r\n")}  \r\n`,
    KEY.replace(/\+/g, " "),
  ])
    assert.strictEqual(parse_key(shape).kind, "rsa");
  assert.strictEqual(parse_key(` ${TOKEN}\n`).kind, "token");
  assert.strictEqual(parse_key("x".repeat(300)).kind, "invalid");
  assert.strictEqual(parse_key("").kind, "invalid");
});

test("an RSA key sends v1 after the greeting", async () => {
  const server = await fake_server({ greeting: "VOTIFIER 1.9" });
  const result = await vote(server.port, KEY);
  server.close();
  assert.deepStrictEqual([result.outcome, result.protocol, result.greeting, result.acknowledged], ["ok", "v1", "VOTIFIER 1.9", false]);
  assert.deepStrictEqual(server.votes, [
    { protocol: "v1", serviceName: "https://example.com/", username: "Notch", address: "1.2.3.4", timestamp: "1700000000000" },
  ]);
});

test("a v1 server that answers ok counts as acknowledged", async () => {
  const server = await fake_server({ v1_reply: '{"status":"ok"}' });
  const result = await vote(server.port, KEY);
  server.close();
  assert.deepStrictEqual([result.outcome, result.protocol, result.acknowledged], ["ok", "v1", true]);
});

test("an RSA key still goes to a listener that never greets, but it isn't reported as delivered", async () => {
  const server = await fake_server({ greeting: null });
  const result = await vote(server.port, KEY);
  server.close();
  assert.deepStrictEqual([result.outcome, result.reason], ["error", "no_greeting"]);
  assert.strictEqual(server.votes.length, 1);
});

test("a greeting that arrives after the vote went still counts as Votifier", async () => {
  const late = net.createServer({ allowHalfOpen: true }, (socket) => {
    socket.on("data", () => {});
    setTimeout(() => socket.end("VOTIFIER 1.9\n"), 2800);
  });
  await new Promise((r) => late.listen(0, "127.0.0.1", r));
  const result = await vote(late.address().port, KEY);
  late.close();
  assert.deepStrictEqual([result.outcome, result.greeting], ["ok", "VOTIFIER 1.9"]);
});

test("read_request turns a relay body into a vote and refuses what can't be sent", () => {
  const ok = read_request({ settings: { key: ` ${TOKEN} `, host: " play.example.com ", port: "8192", data: { user: "Notch", site: "https://crafty.gg" } } }, 1700000000000);
  assert.deepStrictEqual(ok, {
    key: ` ${TOKEN} `,
    host: "play.example.com",
    port: 8192,
    service: "https://crafty.gg",
    username: "Notch",
    address: "127.0.0.1",
    timestamp: 1700000000000,
    timeoutMs: 8000,
  });
  for (const settings of [
    undefined,
    { key: TOKEN, host: "a.b", port: null, data: {} },
    { key: TOKEN, host: "a.b", port: 0, data: {} },
    { key: TOKEN, host: "a.b", port: 65536, data: {} },
    { key: TOKEN, host: "a.b", port: 81.5, data: {} },
    { key: TOKEN, host: "   ", port: 8192, data: {} },
    { key: TOKEN, port: 8192, data: {} },
  ])
    assert.strictEqual(read_request({ settings }, 0), null);
});

test("a token sends a signed v2 vote with the challenge", async () => {
  const server = await fake_server();
  const result = await vote(server.port, TOKEN);
  server.close();
  assert.deepStrictEqual([result.outcome, result.protocol, result.greeting, result.acknowledged], ["ok", "v2", "VOTIFIER 2", true]);
  assert.deepStrictEqual(server.votes, [
    { protocol: "v2", serviceName: "https://example.com/", username: "Notch", address: "1.2.3.4", timestamp: 1700000000000, challenge: "challenge123" },
  ]);
});

test("a wrong token is bad_key, whether the server says so or hangs up", async () => {
  const loud = await fake_server();
  const told = await vote(loud.port, "wrongtoken0000000000000000");
  loud.close();
  assert.deepStrictEqual([told.outcome, told.reason], ["bad_key", "wrong_token"]);
  const quiet = await fake_server({ v2_silent_on_error: true });
  const hung_up = await vote(quiet.port, "wrongtoken0000000000000000");
  quiet.close();
  assert.deepStrictEqual([hung_up.outcome, hung_up.reason], ["bad_key", "closed_without_reply"]);
});

test("a token for a v1-only server is refused before anything is sent", async () => {
  const server = await fake_server({ greeting: "VOTIFIER 1.9" });
  const result = await vote(server.port, TOKEN);
  server.close();
  assert.deepStrictEqual([result.outcome, result.reason, result.protocol], ["bad_key", "v1_only", null]);
  assert.strictEqual(server.votes.length, 0);
});

test("something other than Votifier on the port is an error", async () => {
  const server = await fake_server({ greeting: "SSH-2.0-OpenSSH_9.6" });
  const result = await vote(server.port, KEY);
  server.close();
  assert.deepStrictEqual([result.outcome, result.reason], ["error", "not_votifier"]);
});

test("a closed port is refused and garbage isn't sent", async () => {
  const server = await fake_server();
  const { port } = server;
  server.close();
  await new Promise((r) => setTimeout(r, 50));
  assert.strictEqual((await vote(port, KEY)).outcome, "refused");
  assert.deepStrictEqual(
    [(await vote(port, "x".repeat(300))).outcome, (await vote(port, "x".repeat(300))).reason],
    ["bad_key", "invalid_key"],
  );
});

test("a silent listener times out", async () => {
  const server = net.createServer(() => {}).listen(0, "127.0.0.1");
  await new Promise((r) => server.on("listening", r));
  const result = await vote(server.address().port, TOKEN, { timeoutMs: 300 });
  server.close();
  assert.deepStrictEqual([result.outcome, result.reason], ["timeout", "greeting_timeout"]);
});
