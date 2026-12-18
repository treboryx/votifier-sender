import { constants, createHmac, createPublicKey, KeyObject, publicEncrypt } from "crypto";
import net from "net";

/**
 * How a vote went:
 * - ok: delivered (`acknowledged` says whether the server confirmed it; Votifier v1 usually can't)
 * - bad_key: the key or token can't work with this server, so nothing will until the owner fixes it
 * - refused: nothing listens on that port
 * - timeout: the server didn't connect, greet or answer in time
 * - error: anything else (a bad host, something other than Votifier on the port, a server-side error)
 */
export type Outcome = "ok" | "bad_key" | "refused" | "timeout" | "error";

export interface VoteResult {
  outcome: Outcome;
  /** A machine-readable code for the outcome: `delivered`, `wrong_token`, `v1_only`, `not_votifier`, ... */
  reason: string;
  /** One sentence an owner can act on. */
  message: string;
  /** The protocol used, or null when nothing was sent. */
  protocol: "v1" | "v2" | null;
  /** The server's greeting without its challenge (`VOTIFIER 2`, `VOTIFIER 1.9`), or null when there was none. */
  greeting: string | null;
  /** Whether the server confirmed it took the vote. NuVotifier v2 always answers; v1 servers mostly just hang up. */
  acknowledged: boolean;
}

export interface Vote {
  /** The owner's key as they pasted it: an RSA public key (v1) or a NuVotifier token (v2). */
  key: string;
  host: string;
  port: number;
  /** The service name reward plugins match on, and the name NuVotifier looks a token up by. */
  service: string;
  username: string;
  address: string;
  /** Milliseconds since the epoch. */
  timestamp: number;
  /** The whole exchange's budget. */
  timeoutMs: number;
}

export type ParsedKey =
  | { kind: "rsa"; key: KeyObject }
  | { kind: "token"; token: string }
  | { kind: "invalid" };

const ARMOUR = /-----(BEGIN|END)[^-]*-----/g;
/** Anything this long that isn't an RSA key isn't a token either (NuVotifier's are 26 characters). */
const TOKEN_MAX = 100;
const PRINTABLE = /^[\x21-\x7e]+$/;
/** NuVotifier's v2 frame starts with this magic number. */
const V2_MAGIC = 0x733a;
/**
 * A v1 server that hasn't greeted by now gets the vote anyway: every Votifier greets, but the old sender never
 * waited for it, so a listener that doesn't must keep working.
 */
const GREETING_GRACE_MS = 2500;
/** How long a v1 server gets to answer or hang up after the vote, before it counts as delivered without a word. */
const V1_SETTLE_MS = 1500;

const rsa_from_base64 = (body: string): KeyObject | null => {
  if (!body || !/^[A-Za-z0-9+/=_-]+$/.test(body)) return null;
  const der = Buffer.from(body, "base64");
  for (const type of ["spki", "pkcs1"] as const) {
    try {
      const key = createPublicKey({ key: der, format: "der", type });
      if (key.asymmetricKeyType === "rsa") return key;
    } catch {
      // Not this encoding.
    }
  }
  return null;
};

/**
 * What an owner pasted: an RSA public key in any of the shapes it gets copied in (one line, wrapped, with its
 * BEGIN/END lines, with Windows line breaks, or with `+` turned into spaces by a form), else a NuVotifier token.
 *
 * @param raw - The key as stored.
 */
export const parse_key = (raw: string): ParsedKey => {
  const body = String(raw ?? "").replace(ARMOUR, "");
  // A form or URL decode turns `+` into a space; the old sender put them back, so keys saved that way still work.
  const plus_restored = body.replace(/[\r\n\t]/g, "").trim().replace(/ /g, "+");
  const compact = body.replace(/\s/g, "");
  const key = rsa_from_base64(plus_restored) ?? rsa_from_base64(compact);
  if (key) return { kind: "rsa", key };
  if (compact.length > 0 && compact.length < TOKEN_MAX && PRINTABLE.test(compact)) return { kind: "token", token: compact };
  return { kind: "invalid" };
};

/**
 * The vote a relay request asks for, or null when it names no host or no usable port.
 *
 * @param body - The parsed JSON body: `{ settings: { key, host, port, data: { user, site?, service?, addr? } } }`.
 * @param timestamp - When the vote happened, in milliseconds.
 */
export const read_request = (body: unknown, timestamp: number): Vote | null => {
  const settings = (body as { settings?: unknown } | null)?.settings;
  if (!settings || typeof settings !== "object") return null;
  const { key, host: raw_host, port: raw_port, data: raw_data } = settings as Record<string, unknown>;
  const host = typeof raw_host === "string" ? raw_host.trim() : "";
  const port = Number(raw_port);
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) return null;
  const data = (raw_data && typeof raw_data === "object" ? raw_data : {}) as Record<string, unknown>;
  return {
    key: String(key ?? ""),
    host,
    port,
    // v1 calls it the service, v2 serviceName. Callers send `site`, or `service`.
    service: String(data.service || data.site || "votifier-sender"),
    username: String(data.user ?? ""),
    address: String(data.addr || "127.0.0.1"),
    timestamp,
    timeoutMs: 8000,
  };
};

/**
 * A Votifier v1 vote: the five lines RSA-encrypted (PKCS#1 v1.5) with the server's public key, 256 bytes for the
 * 2048-bit keys every Votifier generates.
 */
export const v1_block = (key: KeyObject, vote: Pick<Vote, "service" | "username" | "address" | "timestamp">): Buffer =>
  publicEncrypt(
    { key, padding: constants.RSA_PKCS1_PADDING },
    Buffer.from(`VOTE\n${vote.service}\n${vote.username}\n${vote.address}\n${vote.timestamp}\n`, "utf8"),
  );

/**
 * A NuVotifier v2 vote: the magic number, the message's length, then `{payload, signature}`, where the payload is the
 * vote as JSON with the server's challenge, signed with HMAC-SHA256 under the token.
 */
export const v2_frame = (
  token: string,
  challenge: string,
  vote: Pick<Vote, "service" | "username" | "address" | "timestamp">,
): Buffer => {
  const payload = JSON.stringify({
    serviceName: vote.service,
    username: vote.username,
    address: vote.address,
    timestamp: vote.timestamp,
    challenge,
  });
  const signature = createHmac("sha256", Buffer.from(token, "utf8")).update(payload, "utf8").digest("base64");
  const message = Buffer.from(JSON.stringify({ payload, signature }), "utf8");
  const header = Buffer.alloc(4);
  header.writeUInt16BE(V2_MAGIC, 0);
  header.writeUInt16BE(message.length, 2);
  return Buffer.concat([header, message]);
};

/** What a server's `{"status":"error",...}` reply means for the owner. */
const server_error = (cause: string, protocol: "v1" | "v2"): Pick<VoteResult, "outcome" | "reason" | "message"> => {
  if (/signature|invalid token/i.test(cause))
    return {
      outcome: "bad_key",
      reason: "wrong_token",
      message: "The server refused the token. Copy the token from your Votifier config.yml again.",
    };
  if (/unknown service/i.test(cause))
    return {
      outcome: "bad_key",
      reason: "unknown_service",
      message: "The server has no token for this site and no default token. Add a `default` token in your Votifier config.yml.",
    };
  if (protocol === "v1" && /decrypt|padding|rsa|key/i.test(cause))
    return {
      outcome: "bad_key",
      reason: "wrong_key",
      message: "The server couldn't read the vote with its key. Copy rsa/public.key from your Votifier folder again.",
    };
  return { outcome: "error", reason: "server_error", message: `The Votifier server refused the vote: ${cause}` };
};

const SOCKET_ERRORS: Record<string, Pick<VoteResult, "outcome" | "reason" | "message">> = {
  ECONNREFUSED: {
    outcome: "refused",
    reason: "refused",
    message: "Nothing is listening on that port. Check the host, the port, and that Votifier is enabled.",
  },
  ETIMEDOUT: { outcome: "timeout", reason: "connect_timeout", message: "The server didn't accept a connection in time." },
  ENOTFOUND: { outcome: "error", reason: "dns", message: "That host name doesn't resolve to an address." },
  EAI_AGAIN: { outcome: "error", reason: "dns", message: "That host name couldn't be resolved right now." },
  EHOSTUNREACH: { outcome: "error", reason: "unreachable", message: "That host can't be reached from the internet." },
  ENETUNREACH: { outcome: "error", reason: "unreachable", message: "That host can't be reached from the internet." },
};

/**
 * Sends one vote and reports how it went. Waits for the server's greeting first, as the protocol has it: the greeting
 * says whether the server takes v2 tokens and carries the challenge a v2 vote is signed with. A token goes as v2 and an
 * RSA key as v1, which every Votifier takes.
 *
 * @param vote - Where to send it, with which key, and the vote itself.
 */
export const send_vote = (vote: Vote): Promise<VoteResult> => {
  const parsed = parse_key(vote.key);
  if (parsed.kind === "invalid")
    return Promise.resolve({
      outcome: "bad_key",
      reason: "invalid_key",
      message: "That isn't a Votifier public key or token. Copy rsa/public.key from your Votifier folder, all of it.",
      protocol: null,
      greeting: null,
      acknowledged: false,
    });

  return new Promise((resolve) => {
    const deadline = Date.now() + vote.timeoutMs;
    const remaining = () => Math.max(1, deadline - Date.now());
    let stage: "connect" | "greeting" | "sent" = "connect";
    let protocol: "v1" | "v2" | null = null;
    let greeting: string | null = null;
    let received = Buffer.alloc(0);
    let settled = false;
    const timers: NodeJS.Timeout[] = [];
    const socket = net.createConnection({ host: vote.host, port: vote.port });
    socket.setNoDelay(true);

    const finish = (result: Pick<VoteResult, "outcome" | "reason" | "message"> & { acknowledged?: boolean }) => {
      if (settled) return;
      settled = true;
      timers.forEach(clearTimeout);
      socket.destroy();
      resolve({ protocol, greeting, acknowledged: false, ...result });
    };
    const delivered = (acknowledged: boolean) => {
      // Every Votifier greets on connect, so a silent port that took the bytes is most likely the game's or another service's.
      if (greeting === null && !acknowledged)
        return finish({
          outcome: "error",
          reason: "no_greeting",
          message: "The vote was sent, but nothing on that port greeted like Votifier does. Check that the port is Votifier's, not the game's.",
        });
      return finish({
        outcome: "ok",
        reason: "delivered",
        message: acknowledged ? "The server confirmed the vote." : "The vote was sent; this server doesn't confirm v1 votes.",
        acknowledged,
      });
    };
    const after = (ms: number, run: () => void) => timers.push(setTimeout(run, Math.min(ms, remaining())));

    const send = (challenge: string | null) => {
      if (stage === "sent") return;
      stage = "sent";
      try {
        if (parsed.kind === "rsa") {
          protocol = "v1";
          socket.end(v1_block(parsed.key, vote));
          // A v1 server reads its 256 bytes and hangs up (VotifierPlus says ok first). Silence counts as sent.
          after(V1_SETTLE_MS, () => delivered(false));
        } else {
          protocol = "v2";
          socket.write(v2_frame(parsed.token, challenge as string, vote));
        }
      } catch (error) {
        finish({ outcome: "error", reason: "send_failed", message: `The vote couldn't be built: ${(error as Error).message}` });
      }
    };

    const on_line = (line: string) => {
      const [word, version, challenge] = line.trim().split(/\s+/);
      if (word === "VOTIFIER") greeting = `VOTIFIER ${version ?? ""}`.trim();
      if (stage === "greeting") {
        if (word !== "VOTIFIER")
          return finish({
            outcome: "error",
            reason: "not_votifier",
            message: "Something answered on that port, but it isn't Votifier. Check the port in your Votifier config.yml.",
          });
        if (parsed.kind === "token" && !challenge)
          return finish({
            outcome: "bad_key",
            reason: "v1_only",
            message:
              "This server's Votifier only takes v1 votes, which need the RSA public key, not a token. Paste rsa/public.key from your Votifier folder, or turn on token support.",
          });
        return send(challenge ?? null);
      }
      // A greeting that lands after a v1 vote went out on the grace timer.
      if (stage === "sent" && word !== "VOTIFIER") {
        let reply: { status?: string; cause?: string; error?: string } | null = null;
        try {
          reply = JSON.parse(line);
        } catch {
          // Not a status line.
        }
        if (reply?.status === "ok") return delivered(true);
        if (reply?.status === "error") return finish(server_error(`${reply.error ?? ""} ${reply.cause ?? ""}`.trim(), protocol ?? "v2"));
        if (protocol === "v2")
          return finish({ outcome: "error", reason: "bad_reply", message: "The server answered the vote with something unexpected." });
      }
    };

    socket.on("connect", () => {
      stage = "greeting";
      if (parsed.kind === "rsa") after(GREETING_GRACE_MS, () => send(null));
    });
    socket.on("data", (chunk: Buffer) => {
      received = Buffer.concat([received, chunk]);
      let newline = received.indexOf(10);
      while (newline !== -1 && !settled) {
        const line = received.subarray(0, newline).toString("utf8");
        received = received.subarray(newline + 1);
        on_line(line);
        newline = received.indexOf(10);
      }
    });
    socket.on("error", (error: NodeJS.ErrnoException) => {
      // A v1 server may reset rather than close once it has the vote.
      if (stage === "sent" && protocol === "v1") return delivered(false);
      finish(
        SOCKET_ERRORS[error.code ?? ""] ?? {
          outcome: "error",
          reason: error.code ? error.code.toLowerCase() : "socket_error",
          message: `The connection failed: ${error.message}`,
        },
      );
    });
    socket.on("close", () => {
      if (settled) return;
      if (received.length) on_line(received.toString("utf8"));
      if (settled) return;
      if (stage === "sent" && protocol === "v1") return delivered(false);
      // NuVotifier always answers a v2 vote; VotifierPlus hangs up instead when the signature is wrong.
      if (stage === "sent")
        return finish({
          outcome: "bad_key",
          reason: "closed_without_reply",
          message: "The server hung up without taking the vote, which usually means a wrong token. Copy the token from your Votifier config.yml again.",
        });
      finish({
        outcome: "error",
        reason: "closed_before_greeting",
        message: "The server hung up before greeting. Check that the port is Votifier's, not the game's.",
      });
    });
    timers.push(
      setTimeout(() => {
        const reason = stage === "connect" ? "connect_timeout" : stage === "greeting" ? "greeting_timeout" : "reply_timeout";
        const message =
          stage === "connect"
            ? "The server didn't accept a connection in time. A firewall may be dropping the port."
            : stage === "greeting"
            ? "The port accepted the connection but Votifier never greeted."
            : "The server didn't answer the vote in time.";
        finish({ outcome: "timeout", reason, message });
      }, vote.timeoutMs),
    );
  });
};
