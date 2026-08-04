#!/usr/bin/env node
/**
 * vHack TLS-Intercepting Proxy (man-in-the-middle for port 6060 / NC Miner)
 * -----------------------------------------------------------------------
 * Port 8182 is plain TCP + AES envelope -> the normal Proxy handles it.
 * Port 6060 (NC Miner) is wrapped in real TLS 1.3, so we cannot read it by
 * watching bytes. This module terminates TLS with our own leaf cert (signed
 * by the Root CA from gen-ca.js), decrypts, inspects the PLAINTEXT, then
 * re-encrypts to the real server over a fresh TLS connection.
 *
 *   game --TLS(our cert)--> [TlsProxy: decrypt/inspect] --TLS--> real server
 *
 * The decrypted plaintext is fed through the SAME inspection pipeline as the
 * main protocol, so if the miner payload is itself an AES line-protocol
 * message it will be decoded and shown with its :COMMAND: name. If it is
 * plain HTTP/JSON it is shown as-is.
 *
 * Requires ./ca/leaf-fullchain.crt and ./ca/leaf.key (run gen-ca.js first).
 */

const tls = require("tls");
const net = require("net");
const fs = require("fs");
const path = require("path");
const { EventEmitter } = require("events");
const { decrypt, enrichPacket } = require("./aes");

const INSPECT_IDLE_MS = Number(process.env.VHACK_INSPECT_IDLE_MS || 120);

function loadCert(dir) {
  const caDir = path.resolve(dir || "ca");
  const certPath = path.join(caDir, "leaf-fullchain.crt");
  const keyPath = path.join(caDir, "leaf.key");
  if (!fs.existsSync(certPath) || !fs.existsSync(keyPath)) {
    throw new Error(
      `Missing TLS cert. Run: node gen-ca.js   (expected ${certPath} and ${keyPath})`
    );
  }
  return {
    cert: fs.readFileSync(certPath),
    key: fs.readFileSync(keyPath),
  };
}

class TlsConnection extends EventEmitter {
  constructor(clientTls, id, target, opts) {
    super();
    this.id = id;
    this.clientTls = clientTls; // decrypted stream from the game
    this.target = target; // { host, port }
    this.serverName = opts.serverName || target.host;
    this.clientAddr = `${clientTls.remoteAddress || "?"}:${clientTls.remotePort || "?"}`;
    this.on("error", () => {});
    this._bind();
  }

  /**
   * Decode complete WebSocket frames from buf. Client->server frames are
   * deliberately XOR-masked by the WebSocket standard; that masking is what
   * previously looked like "encryption" in the viewer.
   */
  _takeWebSocketFrames(buf) {
    const frames = [];
    let offset = 0;
    while (offset + 2 <= buf.length) {
      const b0 = buf[offset];
      const b1 = buf[offset + 1];
      const fin = Boolean(b0 & 0x80);
      const rsv1 = Boolean(b0 & 0x40);
      const opcode = b0 & 0x0f;
      const masked = Boolean(b1 & 0x80);
      let length = b1 & 0x7f;
      let pos = offset + 2;
      if (length === 126) {
        if (pos + 2 > buf.length) break;
        length = buf.readUInt16BE(pos);
        pos += 2;
      } else if (length === 127) {
        if (pos + 8 > buf.length) break;
        const longLength = buf.readBigUInt64BE(pos);
        if (longLength > BigInt(Number.MAX_SAFE_INTEGER)) break;
        length = Number(longLength);
        pos += 8;
      }
      let mask = null;
      if (masked) {
        if (pos + 4 > buf.length) break;
        mask = buf.subarray(pos, pos + 4);
        pos += 4;
      }
      if (pos + length > buf.length) break; // wait for the next TCP chunk
      const payload = Buffer.from(buf.subarray(pos, pos + length));
      if (mask) for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4];
      frames.push({ fin, rsv1, opcode, masked, payload });
      offset = pos + length;
    }
    return { frames, rest: buf.subarray(offset) };
  }

  _makeInspector(direction) {
    let lineBuf = Buffer.alloc(0);
    let wsBuf = Buffer.alloc(0);
    let timer = null;
    let websocket = false;
    let isUpgradeHandshake = false;

    const inspectWebSocket = (data) => {
      wsBuf = Buffer.concat([wsBuf, data]);
      if (wsBuf.length > 8 * 1024 * 1024) {
        console.error(`[tls-proxy] ${direction} WebSocket inspect buffer too large; dropping`);
        wsBuf = Buffer.alloc(0);
        return;
      }
      const taken = this._takeWebSocketFrames(wsBuf);
      wsBuf = taken.rest;
      for (const frame of taken.frames) {
        // Text = protocol messages. Control frames are still shown as a small
        // readable marker; binary / compressed frames remain safely visible.
        let payload = frame.payload;
        if (frame.opcode === 9) payload = Buffer.from(":WS_PING:");
        else if (frame.opcode === 10) payload = Buffer.from(":WS_PONG:");
        else if (frame.opcode === 8) payload = Buffer.from(":WS_CLOSE:");
        this._safeInspect(direction, payload, {
          framing: "websocket",
          websocket: { fin: frame.fin, opcode: frame.opcode, masked: frame.masked, compressed: frame.rsv1 },
        });
      }
    };

    const flush = () => {
      timer = null;
      if (!lineBuf.length) return;
      const payload = Buffer.from(lineBuf);
      lineBuf = Buffer.alloc(0);
      this._safeInspect(direction, payload, { framing: "idle-flush" });
    };

    return (data) => {
      if (websocket) {
        inspectWebSocket(data);
        return;
      }
      lineBuf = Buffer.concat([lineBuf, data]);
      if (lineBuf.length > 8 * 1024 * 1024) {
        lineBuf = Buffer.alloc(0);
        return;
      }
      let idx;
      while ((idx = lineBuf.indexOf("\r\n")) !== -1) {
        const payload = Buffer.from(lineBuf.subarray(0, idx));
        lineBuf = lineBuf.subarray(idx + 2);
        const text = payload.toString("utf8").toLowerCase();
        if (text.startsWith("get ") || text.startsWith("http/1.1 101") || text === "upgrade: websocket") {
          isUpgradeHandshake = true;
        }
        if (payload.length) this._safeInspect(direction, payload, { framing: "crlf" });
        // Empty line terminates the HTTP Upgrade headers. Everything after it
        // belongs to WebSocket framing, not the old CRLF line protocol.
        if (!payload.length && isUpgradeHandshake) {
          websocket = true;
          if (lineBuf.length) {
            const remaining = lineBuf;
            lineBuf = Buffer.alloc(0);
            inspectWebSocket(remaining);
          }
          return;
        }
      }
      if (timer) clearTimeout(timer);
      if (lineBuf.length) {
        timer = setTimeout(flush, INSPECT_IDLE_MS);
        if (timer.unref) timer.unref();
      }
    };
  }

  _safeInspect(direction, payload, meta = {}) {
    try {
      const plainResult = decrypt(payload); // tries AES; falls back to raw
      const packet = enrichPacket({
        direction,
        connId: this.id,
        payloadBuf: payload,
        plainResult,
      });
      packet.client = this.clientAddr;
      packet.server = `${this.target.host}:${this.target.port}`;
      packet.port = this.target.port;
      packet.framing = meta.framing || "crlf";
      packet.tls = true; // decrypted from TLS
      if (meta.websocket) packet.websocket = meta.websocket;

      // Decode the text inside an already-unmasked WebSocket frame. NC Miner
      // sends compact JSON events such as {"a":"claim","blockId":206}.
      if (meta.framing === "websocket") {
        const text = payload.toString("utf8");
        if (meta.websocket && meta.websocket.compressed) {
          packet.command = "WS_COMPRESSED";
          packet.summary = "Compressed WebSocket frame";
        } else {
          try {
            const body = JSON.parse(text);
            const action = typeof body.a === "string" ? body.a : "JSON";
            packet.command = `WS_${action.toUpperCase()}`;
            packet.summary = `WebSocket: ${action}`;
            packet.body = body;
            packet.bodyType = "json";
            packet.plain = text;
            packet.params = [text];
            packet.paramsParsed = [body];
          } catch {
            if (text.startsWith(":")) packet.command = text.replace(/^:|:$/g, "") || "WS";
            else packet.command = `WS_${this.target.port}`;
            packet.summary = "WebSocket text/control frame";
            packet.plain = text;
          }
        }
      } else if (packet.command === "(raw)" || packet.command === "(json)") {
        // Not the AES line protocol: label by port but keep the plaintext.
        packet.command = `TLS${this.target.port}`;
      }
      setImmediate(() => {
        try {
          this.emit("packet", packet);
        } catch {}
      });
    } catch {
      // Never let inspection break the tunnel.
    }
  }

  _bind() {
    const inspectC2S = this._makeInspector("C2S");
    const inspectS2C = this._makeInspector("S2C");

    // Open a fresh TLS connection to the REAL server.
    const upstream = tls.connect(
      {
        host: this.target.host,
        port: this.target.port,
        servername: this.serverName, // SNI = vhack.cc
        // The real server's cert chain is whatever it is; we are a client and
        // only need the tunnel, so do not hard-fail on unknown roots.
        rejectUnauthorized: false,
        ALPNProtocols: ["http/1.1"],
      },
      () => {
        this.emit("status", { type: "open", id: this.id, message: `TLS upstream ${this.target.host}:${this.target.port}` });
      }
    );
    this.upstream = upstream;

    const closeBoth = (why) => {
      if (this.closed) return;
      this.closed = true;
      this.emit("status", { type: "close", id: this.id, message: why });
      try { this.clientTls.destroy(); } catch {}
      try { upstream.destroy(); } catch {}
    };

    // game -> (decrypted) -> inspect -> re-encrypt -> real server
    this.clientTls.on("data", (data) => {
      try {
        if (!upstream.destroyed) upstream.write(data);
        inspectC2S(data);
      } catch (err) {
        this.emit("status", { type: "error", id: this.id, message: err.message });
      }
    });
    // real server -> (decrypted) -> inspect -> re-encrypt -> game
    upstream.on("data", (data) => {
      try {
        if (!this.clientTls.destroyed) this.clientTls.write(data);
        inspectS2C(data);
      } catch (err) {
        this.emit("status", { type: "error", id: this.id, message: err.message });
      }
    });

    this.clientTls.on("close", () => closeBoth("client closed"));
    upstream.on("close", () => closeBoth("upstream closed"));
    this.clientTls.on("error", (e) => {
      this.emit("status", { type: "error", id: this.id, message: `client ${e.code || e.message}` });
      closeBoth("client error");
    });
    upstream.on("error", (e) => {
      this.emit("status", { type: "error", id: this.id, message: `upstream ${e.code || e.message}` });
      closeBoth("upstream error");
    });
  }
}

class TlsProxy extends EventEmitter {
  constructor({ host = "127.0.0.1", port, targetHost, targetPort, serverName, caDir = "ca", idBase = 0 } = {}) {
    super();
    this.host = host;
    this.port = port;
    this.targetHost = targetHost;
    this.targetPort = targetPort || port;
    this.serverName = serverName || targetHost;
    this._connSeq = idBase;
    const creds = loadCert(caDir);
    this.server = tls.createServer(
      {
        key: creds.key,
        cert: creds.cert,
        // TLS 1.3 seen in the capture; allow 1.2 as fallback.
        minVersion: "TLSv1.2",
        ALPNProtocols: ["http/1.1"],
      },
      (clientTls) => {
        try {
          clientTls.setNoDelay(true);
        } catch {}
        const id = ++this._connSeq;
        const conn = new TlsConnection(clientTls, id, { host: this.targetHost, port: this.targetPort }, { serverName: this.serverName });
        conn.listenPort = this.port;
        conn.on("packet", (p) => { try { this.emit("packet", p); } catch {} });
        conn.on("status", (s) => { try { this.emit("status", s); } catch {} });
      }
    );
    this.server.on("tlsClientError", (err, sock) => {
      // A pinned client refuses our cert here -> report clearly.
      this.emit("status", {
        type: "error",
        id: 0,
        message: `TLS client error on :${this.port} (${err.code || err.message}). ` +
          `If this repeats, the game is certificate-pinned and cannot be intercepted.`,
      });
      try { sock && sock.destroy(); } catch {}
    });
    this.server.on("error", (err) => this.emit("error", err));
  }

  listen() {
    return new Promise((resolve, reject) => {
      this.server.once("error", reject);
      this.server.listen(this.port, this.host, () => {
        this.server.removeListener("error", reject);
        resolve();
      });
    });
  }
}

module.exports = { TlsProxy, loadCert };
