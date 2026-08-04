const crypto = require("crypto");

// Default key from public research (vhack-decryptor). Override with --key if outdated.
let ENCRYPTION_KEY = "a9c21fe75ceae3f1cad35f189c7ba866";

function setEncryptionKey(key) {
  if (!key) return;
  ENCRYPTION_KEY = String(key);
}

function encrypt(buffer) {
  const iv = crypto
    .createHash("md5")
    .update(crypto.randomBytes(32))
    .digest("hex")
    .substring(0, 16);
  const cipher = crypto.createCipheriv("aes-256-cbc", ENCRYPTION_KEY, iv);
  const encData =
    cipher.update(buffer.toString("utf-8"), "utf8", "base64") +
    cipher.final("base64");
  const rawPacket = Buffer.from(
    JSON.stringify({
      data: encData,
      checksum: Buffer.from(iv).toString("base64"),
    })
  );
  return Buffer.concat([rawPacket, Buffer.from([0x0d, 0x0a])]);
}

function decrypt(buffer) {
  // Keep original bytes for fallback; only trim a copy for JSON parse attempts.
  const rawText = Buffer.isBuffer(buffer) ? buffer.toString("utf-8") : String(buffer || "");
  const text = rawText.trim();
  if (text.startsWith(":")) {
    return {
      plain: Buffer.from(text, "utf-8"),
      encrypted: false,
      envelope: null,
    };
  }
  try {
    const json = JSON.parse(text);
    if (!json || !json.data || !json.checksum) {
      return {
        plain: Buffer.from(text || rawText, "utf-8"),
        encrypted: false,
        envelope: null,
      };
    }
    const iv = Buffer.from(String(json.checksum), "base64").toString("utf-8");
    // aes-256-cbc requires 32-byte key and 16-byte iv
    const keyBuf = Buffer.from(String(ENCRYPTION_KEY), "utf-8");
    const ivBuf = Buffer.from(iv, "utf-8");
    if (keyBuf.length !== 32 || ivBuf.length !== 16) {
      return {
        plain: Buffer.from(text, "utf-8"),
        encrypted: false,
        envelope: { error: "bad_key_or_iv_length", keyLen: keyBuf.length, ivLen: ivBuf.length },
      };
    }
    const decipher = crypto.createDecipheriv("aes-256-cbc", keyBuf, ivBuf);
    const plain =
      decipher.update(String(json.data), "base64", "utf-8") + decipher.final("utf-8");
    return {
      plain: Buffer.from(plain, "utf-8"),
      encrypted: true,
      envelope: {
        data: json.data,
        checksum: json.checksum,
        iv,
        algorithm: "aes-256-cbc",
      },
    };
  } catch {
    return {
      plain: Buffer.from(text || rawText, "utf-8"),
      encrypted: false,
      envelope: null,
    };
  }
}

function tryParseJson(value) {
  if (typeof value !== "string") return { ok: false, value };
  const t = value.trim();
  if (!t) return { ok: false, value };
  if (!(t.startsWith("{") || t.startsWith("["))) return { ok: false, value };
  try {
    return { ok: true, value: JSON.parse(t) };
  } catch {
    return { ok: false, value };
  }
}

function summarizeCommand(command, body, params) {
  const cmd = String(command || "").toUpperCase();
  try {
    if (cmd === "GETNETNEW" || cmd === "GETNET") {
      return `Request network list (arg=${params[0] ?? ""})`;
    }
    if (cmd === "NET10" || cmd === "NET" || cmd.startsWith("NET")) {
      const ips = body?.networkIPs || body?.ips || [];
      const n = Array.isArray(ips) ? ips.length : 0;
      const cc = body?.connectionCount;
      const st = body?.serverTime;
      return `Network list: ${n} IPs` +
        (cc != null ? `, connections=${cc}` : "") +
        (st ? `, serverTime=${st}` : "");
    }
    if (cmd === "PING") return `Ping ${params[0] || ""}`.trim();
    if (cmd === "PONG") return `Pong ${params[0] || ""}`.trim();
    if (cmd === "EXPLOIT" || cmd === "DIRECTEXPLOIT") {
      return `Exploit request (${params.filter(Boolean).join(", ") || "no params"})`;
    }
    if (body && typeof body === "object") {
      const keys = Object.keys(body);
      return `JSON body keys: ${keys.slice(0, 8).join(", ")}${keys.length > 8 ? "…" : ""}`;
    }
    if (params?.length) return `Params: ${params.length}`;
    return "";
  } catch {
    return "";
  }
}

/**
 * Parse vHack line protocol:
 *  :CMD:
 *  :CMD::a::b
 *  :CMD: {json}
 *  :CMD::{json}
 */
function parseCommand(payloadString) {
  const text = String(payloadString || "").trim();
  const match = text.match(/^:([a-zA-Z0-9_]+):(.*)$/s);
  if (!match) {
    const asJson = tryParseJson(text);
    return {
      command: asJson.ok ? "(json)" : "(raw)",
      params: text ? [text] : [],
      paramsParsed: text ? [asJson.ok ? asJson.value : text] : [],
      body: asJson.ok ? asJson.value : null,
      bodyType: asJson.ok ? typeof asJson.value : text ? "string" : "empty",
      raw: text,
      summary: asJson.ok ? "Raw JSON payload" : "Raw payload",
    };
  }

  const command = match[1];
  let rest = match[2] ?? "";
  // Normalize leading colons from ::param style
  // Keep empty segments meaningful when using ::
  let params = [];
  if (rest.startsWith(":")) {
    // :CMD::a::b  => rest = ":a::b"
    rest = rest.slice(1);
    params = rest.length ? rest.split("::") : [];
  } else if (rest.length) {
    // :CMD:something  (often JSON body directly)
    // If it contains :: treat as multi-param, else single body/param
    if (rest.includes("::")) params = rest.split("::");
    else params = [rest];
  }

  const paramsParsed = params.map((p) => {
    const j = tryParseJson(p);
    return j.ok ? j.value : p;
  });

  // Prefer first object/array as body
  let body = null;
  for (const p of paramsParsed) {
    if (p && typeof p === "object") {
      body = p;
      break;
    }
  }
  // Or whole rest as json
  if (!body) {
    const whole = tryParseJson(match[2].replace(/^:/, "").trim());
    if (whole.ok) body = whole.value;
  }

  const bodyType = body
    ? Array.isArray(body)
      ? "array"
      : "object"
    : params.length
      ? "string-params"
      : "empty";

  return {
    command,
    params,
    paramsParsed,
    body,
    bodyType,
    raw: text,
    summary: summarizeCommand(command, body, params),
  };
}

function enrichPacket({ direction, connId, payloadBuf, plainResult }) {
  const rawBuf = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(payloadBuf || "");
  const plainStr = plainResult.plain.toString("utf-8");
  const parsed = parseCommand(plainStr);
  const plainBuf = Buffer.from(plainStr, "utf-8");

  return {
    id: connId,
    direction,
    ts: Date.now(),
    tsIso: new Date().toISOString(),
    command: parsed.command,
    summary: parsed.summary,
    params: parsed.params,
    paramsParsed: parsed.paramsParsed,
    body: parsed.body,
    bodyType: parsed.bodyType,
    plain: plainStr,
    rawWire: rawBuf.toString("utf-8"),
    encrypted: !!plainResult.encrypted,
    envelope: plainResult.envelope,
    sizes: {
      wireBytes: rawBuf.length,
      plainBytes: plainBuf.length,
      plainChars: plainStr.length,
      paramCount: parsed.params.length,
    },
    hex: {
      wireHead: rawBuf.subarray(0, Math.min(64, rawBuf.length)).toString("hex"),
      plainHead: plainBuf.subarray(0, Math.min(64, plainBuf.length)).toString("hex"),
    },
  };
}

module.exports = {
  setEncryptionKey,
  encrypt,
  decrypt,
  parseCommand,
  enrichPacket,
  getEncryptionKey: () => ENCRYPTION_KEY,
};
