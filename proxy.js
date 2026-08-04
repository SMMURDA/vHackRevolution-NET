const net = require("net");
const dns = require("dns");
const { EventEmitter } = require("events");
const { decrypt, enrichPacket } = require("./aes");

let TARGET_HOST = "vhack.cc";
let TARGET_PORT = 8182;

// How long a stream may stay quiet before leftover (non-CRLF) bytes are
// inspected as one packet. Only affects the viewer, never the forward path.
const INSPECT_IDLE_MS = Number(process.env.VHACK_INSPECT_IDLE_MS || 120);

function setTarget(host, port) {
  if (host) TARGET_HOST = host;
  if (port) TARGET_PORT = Number(port);
}

function getTarget() {
  return { host: TARGET_HOST, port: TARGET_PORT };
}

function isLoopbackIp(ip) {
  return (
    ip === "127.0.0.1" ||
    ip === "0.0.0.0" ||
    ip === "::1" ||
    (typeof ip === "string" && ip.startsWith("127."))
  );
}

/**
 * Resolve hostname to public IPv4, BYPASSING local hosts file.
 * dns.lookup() uses hosts (bad when 127.0.0.1 vhack.cc is set).
 * dns.Resolver + public DNS returns the real game server IP.
 */
function resolveTargetIPv4(hostname) {
  return new Promise((resolve, reject) => {
    if (net.isIP(hostname)) {
      if (isLoopbackIp(hostname)) {
        reject(
          new Error(
            `Target IP ${hostname} is loopback. Proxy would connect to itself. Use real vhack server IP.`
          )
        );
        return;
      }
      resolve(hostname);
      return;
    }

    const resolver = new dns.Resolver();
    // Bypass OS hosts file
    try {
      resolver.setServers(["8.8.8.8", "1.1.1.1", "8.8.4.4", "9.9.9.9"]);
    } catch {}

    resolver.resolve4(hostname, (err, addresses) => {
      if (err || !addresses || !addresses.length) {
        // last resort: system lookup (may hit hosts — validate loopback)
        dns.lookup(hostname, { family: 4 }, (err2, address) => {
          if (err2) {
            reject(err || err2);
            return;
          }
          if (isLoopbackIp(address)) {
            reject(
              new Error(
                `DNS for ${hostname} resolved to ${address} (hosts loop). Remove hosts line or pass --target <real-ip>`
              )
            );
            return;
          }
          resolve(address);
        });
        return;
      }
      const address = addresses[0];
      if (isLoopbackIp(address)) {
        reject(
          new Error(
            `Public DNS returned loopback for ${hostname}: ${address}. Refusing to start.`
          )
        );
        return;
      }
      resolve(address);
    });
  });
}

class Connection extends EventEmitter {
  constructor(localSocket, id, target = null) {
    super();
    this.id = id;
    // Each listener may forward to its own port (8182 game, 80/443 miner, ...)
    this.target = target || { host: TARGET_HOST, port: TARGET_PORT };
    this.localSocket = localSocket;
    this.remoteSocket = new net.Socket();
    this.closed = false;
    this.clientAddr = `${localSocket.remoteAddress || "?"}:${localSocket.remotePort || "?"}`;
    // Prevent listener errors from becoming uncaught and killing sockets.
    this.on("error", () => {});
    this._bind();
  }

  /**
   * IMPORTANT: never throw from here. Game traffic must keep flowing even if
   * decrypt/parse/UI logging fails.
   */
  _safeInspect(direction, payload, meta = {}) {
    try {
      const plainResult = decrypt(payload);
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
      // Non line-based services (NC Miner on :6060) produce no :COMMAND: name.
      // Label them by port so they are still visible and filterable in the UI.
      if (packet.framing !== "crlf" && (packet.command === "(raw)" || packet.command === "(json)")) {
        packet.command = `PORT${this.target.port}`;
        packet.summary = packet.summary || `${payload.length} bytes (non-CRLF framing)`;
      }
      // emit async so listener exceptions cannot block TCP forward path
      setImmediate(() => {
        try {
          this.emit("packet", packet);
        } catch (err) {
          console.error("[packet emit error]", err && err.message ? err.message : err);
        }
      });
    } catch (err) {
      console.error("[inspect error]", direction, err && err.message ? err.message : err);
      try {
        const raw = Buffer.isBuffer(payload) ? payload.toString("utf-8") : String(payload || "");
        setImmediate(() => {
          this.emit("packet", {
            id: this.id,
            direction,
            ts: Date.now(),
            tsIso: new Date().toISOString(),
            command: "(unparsed)",
            summary: "inspect failed: " + (err && err.message ? err.message : "error"),
            params: [],
            paramsParsed: [],
            body: null,
            bodyType: "error",
            plain: raw,
            rawWire: raw,
            encrypted: false,
            envelope: null,
            sizes: {
              wireBytes: Buffer.isBuffer(payload) ? payload.length : 0,
              plainBytes: Buffer.byteLength(raw),
              plainChars: raw.length,
              paramCount: 0,
            },
            hex: { wireHead: "", plainHead: "" },
            client: this.clientAddr,
            server: `${this.target.host}:${this.target.port}`,
            port: this.target.port,
            framing: meta.framing || "crlf",
          });
        });
      } catch {}
    }
  }

  /** Forward the exact original bytes with zero framing assumptions. */
  _forwardRaw(fromBufName, chunk, targetSocket) {
    if (!targetSocket || targetSocket.destroyed) return;
    try {
      targetSocket.write(chunk);
    } catch (err) {
      console.error("[forward raw error]", fromBufName, err && err.message ? err.message : err);
    }
  }

  _forwardLine(fromBufName, payload, targetSocket) {
    // Always forward original bytes first (plus CRLF), regardless of inspect.
    if (!targetSocket || targetSocket.destroyed) return;
    try {
      targetSocket.write(Buffer.concat([payload, Buffer.from("\r\n")]));
    } catch (err) {
      console.error("[forward error]", fromBufName, err && err.message ? err.message : err);
    }
  }

  _bind() {
    this.remoteSocket.connect({
      host: this.target.host,
      port: this.target.port,
      family: 4,
    });

    this.remoteSocket.on("connect", () => {
      this.emit("status", {
        type: "connected",
        id: this.id,
        remote: `${this.target.host}:${this.target.port}`,
        local: this.clientAddr,
      });
    });

    const closeBoth = (why) => {
      if (this.closed) return;
      this.closed = true;
      try {
        this.localSocket.destroy();
      } catch {}
      try {
        this.remoteSocket.destroy();
      } catch {}
      this.emit("status", { type: "closed", id: this.id, why: why || "" });
    };

    this.remoteSocket.on("close", () => closeBoth("remote_close"));
    this.localSocket.on("close", () => closeBoth("local_close"));
    this.remoteSocket.on("error", (err) => {
      this.emit("status", { type: "error", id: this.id, message: err.message, side: "remote" });
      closeBoth("remote_error");
    });
    this.localSocket.on("error", (err) => {
      this.emit("status", { type: "error", id: this.id, message: err.message, side: "local" });
      closeBoth("local_error");
    });

    /**
     * Build an inspector for one direction.
     *
     * The main protocol on :8182 is CRLF-delimited, but other services (the
     * NC Miner on :6060) are NOT. Without an idle flush, a non-CRLF stream
     * would never produce a single "line", so nothing at all would appear in
     * the viewer even though the traffic is flowing perfectly.
     *
     * Strategy: consume every CRLF frame, then, if bytes remain and the
     * socket goes quiet, emit the leftover as one packet.
     */
    const makeInspector = (direction) => {
      let buf = Buffer.alloc(0);
      let timer = null;

      const flushResidual = () => {
        timer = null;
        if (!buf.length) return;
        const payload = Buffer.from(buf);
        buf = Buffer.alloc(0);
        this._safeInspect(direction, payload, { framing: "idle-flush" });
      };

      return (data) => {
        buf = Buffer.concat([buf, data]);
        if (buf.length > 8 * 1024 * 1024) {
          console.error(`[proxy] ${direction} inspect buffer too large, dropping backlog`, this.id);
          buf = Buffer.alloc(0);
          return;
        }
        let idx;
        while ((idx = buf.indexOf("\r\n")) !== -1) {
          const payload = Buffer.from(buf.subarray(0, idx));
          buf = buf.subarray(idx + 2);
          if (payload.length) this._safeInspect(direction, payload, { framing: "crlf" });
        }
        if (timer) clearTimeout(timer);
        if (buf.length) {
          timer = setTimeout(flushResidual, INSPECT_IDLE_MS);
          if (timer.unref) timer.unref();
        }
      };
    };

    const inspectS2C = makeInspector("S2C");
    const inspectC2S = makeInspector("C2S");

    // SERVER -> CLIENT
    this.remoteSocket.on("data", (data) => {
      try {
        // TRANSPARENCY FIX: forward the raw chunk IMMEDIATELY and unmodified.
        // The old code only forwarded CRLF-terminated lines, so any framing
        // that is not line-based (or a payload whose terminator has not
        // arrived yet) was buffered forever -> the feature looked like
        // "connection lost" while the rest of the game kept working.
        this._forwardRaw("S2C", data, this.localSocket);
        // Inspection works on a SEPARATE copy and can never stall traffic.
        inspectS2C(data);
      } catch (err) {
        console.error("[S2C handler error]", err);
      }
    });

    // CLIENT -> SERVER
    this.localSocket.on("data", (data) => {
      try {
        this._forwardRaw("C2S", data, this.remoteSocket);
        inspectC2S(data);
      } catch (err) {
        console.error("[C2S handler error]", err);
      }
    });
  }
}

class Proxy extends EventEmitter {
  constructor({ host = "127.0.0.1", port = 8182, targetHost = null, targetPort = null, idBase = 0 } = {}) {
    super();
    this.host = host;
    this.port = port;
    // Fall back to the global target, but keep the SAME port by default so a
    // listener on :443 forwards to the real server :443, not to :8182.
    this.targetHost = targetHost;
    this.targetPort = targetPort || port;
    this.server = net.createServer({ allowHalfOpen: false });
    this._connSeq = idBase;
    this.server.on("connection", (socket) => {
      // Reduce latency for game traffic
      try {
        socket.setNoDelay(true);
        socket.setKeepAlive(true, 15000);
      } catch {}
      const id = ++this._connSeq;
      const conn = new Connection(socket, id, {
        host: this.targetHost || TARGET_HOST,
        port: this.targetPort,
      });
      conn.listenPort = this.port;
      try {
        conn.remoteSocket.setNoDelay(true);
        conn.remoteSocket.setKeepAlive(true, 15000);
      } catch {}
      conn.on("packet", (p) => {
        try {
          this.emit("packet", p);
        } catch (err) {
          console.error("[proxy packet listener]", err);
        }
      });
      conn.on("status", (s) => {
        try {
          this.emit("status", s);
        } catch {}
      });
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

module.exports = {
  Proxy,
  setTarget,
  getTarget,
  resolveTargetIPv4,
  isLoopbackIp,
  VHACK_HOST: "vhack.cc",
  VHACK_PORT: 8182,
};
