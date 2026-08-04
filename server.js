#!/usr/bin/env node
/**
 * vHack API Viewer
 * Local MITM proxy + web UI to inspect decrypted client↔server packets.
 * Observational only: forwards traffic as-is, does not inject/automate commands.
 */
const http = require("http");
const fs = require("fs");
const path = require("path");
const {
  Proxy,
  setTarget,
  getTarget,
  resolveTargetIPv4,
  isLoopbackIp,
  VHACK_HOST,
  VHACK_PORT,
} = require("./proxy");
const { setEncryptionKey, getEncryptionKey } = require("./aes");
const { TlsProxy } = require("./tls-proxy");
const net = require("net");
function netIsIP(h) { return !!net.isIP(h); }

function parseArgs(argv) {
  const out = {
    host: "127.0.0.1",
    port: 8182,
    ui: 8787,
    key: null,
    maxPackets: 5000,
    target: VHACK_HOST,
    targetPort: VHACK_PORT,
    resolveIp: true,
    // Extra listen ports. The hosts file hijacks the WHOLE hostname, so every
    // port the game uses (miner/web endpoints included) must be proxied too.
    extraPorts: [],
    // Ports that speak real TLS (NC Miner on 6060). These are terminated with
    // our own CA so the plaintext inside TLS becomes visible.
    tlsPorts: [],
    caDir: "ca",
  };
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--host") out.host = argv[++i];
    else if (a === "--port") out.port = Number(argv[++i]);
    else if (a === "--ui") out.ui = Number(argv[++i]);
    else if (a === "--key") out.key = argv[++i];
    else if (a === "--max") out.maxPackets = Number(argv[++i]);
    else if (a === "--target") out.target = argv[++i];
    else if (a === "--target-port") out.targetPort = Number(argv[++i]);
    else if (a === "--no-resolve-ip") out.resolveIp = false;
    else if (a === "--ports")
      out.extraPorts = String(argv[++i] || "")
        .split(",")
        .map((v) => Number(String(v).trim()))
        .filter((v) => Number.isInteger(v) && v > 0 && v < 65536);
    else if (a === "--tls-ports")
      out.tlsPorts = String(argv[++i] || "")
        .split(",")
        .map((v) => Number(String(v).trim()))
        .filter((v) => Number.isInteger(v) && v > 0 && v < 65536);
    else if (a === "--ca-dir") out.caDir = argv[++i];
    else if (a === "--help" || a === "-h") out.help = true;
  }
  return out;
}

const args = parseArgs(process.argv);
if (args.help) {
  console.log(`vHack API Viewer

Usage:
  node server.js [options]

Options:
  --host <ip>          Proxy listen host (default 127.0.0.1)
  --port <n>           Proxy listen port (default 8182)
  --ui <n>             Web UI port (default 8787)
  --target <host|ip>   Real game server (default vhack.cc)
  --target-port <n>    Real game server port (default 8182)
  --no-resolve-ip      Do not pre-resolve target to IPv4
  --ports <a,b,c>      Extra ports to listen AND forward 1:1 (e.g. 80,443,8183)
                       Needed because hosts hijacks every port of the hostname
  --tls-ports <a,b>    Ports to intercept as TLS (NC Miner: 6060)
                       Run 'node gen-ca.js' first and install ca/rootCA.crt
  --ca-dir <path>      Folder holding the CA/leaf cert (default ./ca)
  --key <hex>          AES key override if default is outdated
  --max <n>            Max packets kept in memory (default 5000)
`);
  process.exit(0);
}

if (args.key) setEncryptionKey(args.key);

/** In-memory store. Clear bumps sessionId so old exports can't mix. */
let sessionId = 1;
let sessionStartedAt = Date.now();
let packets = [];
let packetSeq = 0;
const clients = new Set();

function snapshotMeta() {
  return {
    sessionId,
    sessionStartedAt,
    sessionStartedAtIso: new Date(sessionStartedAt).toISOString(),
    exportedAt: Date.now(),
    exportedAtIso: new Date().toISOString(),
    count: packets.length,
  };
}

function pushPacket(p) {
  try {
    // latency vs previous opposite-direction on same conn
    let latencyMs = null;
    for (let i = packets.length - 1; i >= 0 && i >= packets.length - 40; i--) {
      const prev = packets[i];
      if (prev.id === p.id && prev.direction !== p.direction) {
        latencyMs = p.ts - prev.ts;
        break;
      }
    }
    const row = {
      seq: ++packetSeq,
      sessionId,
      latencyMs,
      ...p,
    };
    packets.push(row);
    if (packets.length > args.maxPackets) packets = packets.slice(-args.maxPackets);
    // stringify can be heavy on huge NET10 bodies; never throw to proxy path
    try {
      broadcast({ type: "packet", data: row });
    } catch (err) {
      console.error("[broadcast error]", err && err.message ? err.message : err);
    }
  } catch (err) {
    console.error("[pushPacket error]", err && err.message ? err.message : err);
  }
}

function clearPackets() {
  packets = [];
  packetSeq = 0;
  sessionId += 1;
  sessionStartedAt = Date.now();
  broadcast({
    type: "cleared",
    data: { sessionId, sessionStartedAt },
  });
  return snapshotMeta();
}

function pushStatus(s) {
  broadcast({ type: "status", data: { ts: Date.now(), ...s } });
}

function broadcast(msg) {
  const payload = `data: ${JSON.stringify(msg)}\n\n`;
  for (const res of clients) {
    try {
      res.write(payload);
    } catch {
      clients.delete(res);
    }
  }
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf-8")));
    req.on("error", reject);
  });
}

const mime = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
};

function sendFile(res, filePath) {
  const ext = path.extname(filePath);
  res.writeHead(200, {
    "Content-Type": mime[ext] || "application/octet-stream",
    "Cache-Control": "no-store",
  });
  fs.createReadStream(filePath).pipe(res);
}

function sendJson(res, status, obj) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  });
  res.end(JSON.stringify(obj));
}

const uiServer = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://" + (req.headers.host || "127.0.0.1"));
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  if (req.method === "OPTIONS") {
    res.writeHead(204);
    res.end();
    return;
  }

  if (url.pathname === "/api/health") {
    const t = getTarget();
    sendJson(res, 200, {
      ok: true,
      proxy: {
        host: args.host,
        port: args.port,
        target: `${t.host}:${t.port}`,
      },
      ui: args.ui,
      packets: packets.length,
      sessionId,
      sessionStartedAt,
      keyPreview: getEncryptionKey().slice(0, 8) + "…",
    });
    return;
  }

  if (url.pathname === "/api/packets") {
    const q = url.searchParams.get("q") || "";
    const dir = url.searchParams.get("dir") || "";
    const cmd = (url.searchParams.get("cmd") || "").toLowerCase();
    const wantSession = url.searchParams.get("sessionId");
    let list = packets;
    if (wantSession) list = list.filter((p) => String(p.sessionId) === String(wantSession));
    if (dir === "C2S" || dir === "S2C") list = list.filter((p) => p.direction === dir);
    if (cmd) list = list.filter((p) => String(p.command).toLowerCase().includes(cmd));
    if (q) {
      const qq = q.toLowerCase();
      list = list.filter((p) => {
        const hay = [p.plain, p.command, p.summary, JSON.stringify(p.body || "")]
          .join(" ")
          .toLowerCase();
        return hay.includes(qq);
      });
    }
    const limit = Math.min(Number(url.searchParams.get("limit") || 500), 5000);
    sendJson(res, 200, {
      ...snapshotMeta(),
      total: list.length,
      packets: list.slice(-limit),
    });
    return;
  }

  if (url.pathname === "/api/clear" && req.method === "POST") {
    const meta = clearPackets();
    sendJson(res, 200, { ok: true, ...meta });
    return;
  }

  // Export ONLY current in-memory session packets (never stale file cache)
  if (url.pathname === "/api/export") {
    const mode = url.searchParams.get("mode") || "all"; // all | filtered handled client-side mostly
    const seq = url.searchParams.get("seq");
    let list = packets;
    if (seq) {
      const one = packets.find((p) => String(p.seq) === String(seq));
      list = one ? [one] : [];
    }
    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    const fname =
      seq != null
        ? `vhack-packet-s${sessionId}-seq${seq}-${stamp}.json`
        : `vhack-session-${sessionId}-${stamp}.json`;
    const payload = {
      meta: {
        ...snapshotMeta(),
        mode,
        note: "Export from current live session only. Clear starts a new sessionId.",
      },
      packets: list,
    };
    res.writeHead(200, {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store, no-cache, must-revalidate",
      Pragma: "no-cache",
      Expires: "0",
      "Content-Disposition": `attachment; filename="${fname}"`,
    });
    res.end(JSON.stringify(payload, null, 2));
    return;
  }

  // Client can POST a precise export body (filtered / single / pair) — always current UI selection
  if (url.pathname === "/api/export-data" && req.method === "POST") {
    try {
      const raw = await readBody(req);
      const body = raw ? JSON.parse(raw) : {};
      const list = Array.isArray(body.packets) ? body.packets : [];
      // Only allow packets that still exist in current session (prevents stale client state)
      const allowed = new Set(packets.map((p) => p.seq));
      const safe = list.filter((p) => p && allowed.has(p.seq) && p.sessionId === sessionId);
      const stamp = new Date().toISOString().replace(/[:.]/g, "-");
      const label = (body.label || "selection").replace(/[^a-zA-Z0-9_-]+/g, "_");
      const fname = `vhack-${label}-s${sessionId}-${stamp}.json`;
      const payload = {
        meta: {
          ...snapshotMeta(),
          mode: body.mode || "selection",
          requested: list.length,
          exported: safe.length,
          note: "Only packets from the active session are included.",
        },
        packets: safe,
      };
      res.writeHead(200, {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "Content-Disposition": `attachment; filename="${fname}"`,
      });
      res.end(JSON.stringify(payload, null, 2));
    } catch (err) {
      sendJson(res, 400, { ok: false, error: err.message });
    }
    return;
  }

  if (url.pathname === "/api/stream") {
    res.writeHead(200, {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache",
      Connection: "keep-alive",
    });
    res.write(
      `data: ${JSON.stringify({
        type: "hello",
        data: { packets: packets.length, sessionId, sessionStartedAt },
      })}\n\n`
    );
    clients.add(res);
    req.on("close", () => clients.delete(res));
    return;
  }

  let file = url.pathname === "/" ? "/index.html" : url.pathname;
  file = path.normalize(file).replace(/^(\.\.[/\\])+/, "");
  const full = path.join(__dirname, "public", file);
  if (!full.startsWith(path.join(__dirname, "public"))) {
    res.writeHead(403);
    res.end("Forbidden");
    return;
  }
  if (fs.existsSync(full) && fs.statSync(full).isFile()) {
    sendFile(res, full);
    return;
  }
  res.writeHead(404);
  res.end("Not found");
});

async function main() {
  let targetHost = args.target;

  // Always try to get a REAL public IP. Never fall back to hostname if hosts points to 127.0.0.1
  // (that caused infinite connect loop: proxy -> 127.0.0.1:8182 -> proxy -> ...)
  if (args.resolveIp || !netIsIP(args.target)) {
    try {
      const ip = await resolveTargetIPv4(args.target);
      console.log(`[dns] ${args.target} -> ${ip}  (public DNS, bypass hosts)`);
      targetHost = ip;
    } catch (err) {
      console.error(`[dns] FAILED safe resolve for ${args.target}: ${err.message}`);
      console.error("");
      console.error("QUICK FIX:");
      console.error("  1) Remove the hosts line first:  127.0.0.1 vhack.cc");
      console.error("  2) ipconfig /flushdns");
      console.error("  3) Check the real IP:");
      console.error("       nslookup vhack.cc 8.8.8.8");
      console.error("  4) Run:");
      console.error("       node server.js --target <REAL_IP>");
      console.error("  5) Then add hosts again: 127.0.0.1 vhack.cc");
      process.exit(1);
    }
  }

  if (isLoopbackIp(targetHost)) {
    console.error(`[fatal] Target ${targetHost} is a loopback address — the proxy will connect to itself.`);
    console.error("Run with: node server.js --target <PUBLIC_VHACK_IP>");
    process.exit(1);
  }

  setTarget(targetHost, args.targetPort);

  const tlsPortSet = new Set(args.tlsPorts);
  const listenPorts = [args.port, ...args.extraPorts].filter(
    (p, i, arr) => arr.indexOf(p) === i
  );
  // A TLS port must also be listened on even if not passed via --ports.
  for (const p of args.tlsPorts) if (!listenPorts.includes(p)) listenPorts.push(p);
  const activePorts = [];

  for (let i = 0; i < listenPorts.length; i++) {
    const listenPort = listenPorts[i];

    // ---- TLS-intercepted port (NC Miner) ----
    if (tlsPortSet.has(listenPort)) {
      const forwardPort = listenPort;
      let tlsProxy;
      try {
        tlsProxy = new TlsProxy({
          host: args.host,
          port: listenPort,
          targetHost,
          targetPort: forwardPort,
          serverName: VHACK_HOST,
          caDir: args.caDir,
          idBase: i * 100000,
        });
      } catch (err) {
        console.error(`[warn] TLS intercept disabled on ${listenPort}: ${err.message}`);
        continue;
      }
      tlsProxy.on("packet", pushPacket);
      tlsProxy.on("status", (s) => {
        console.log(`[status]`, s);
        pushStatus(s);
      });
      try {
        await tlsProxy.listen();
        activePorts.push(`${listenPort} -> ${targetHost}:${forwardPort}  [TLS intercept]`);
      } catch (err) {
        console.error(`[warn] cannot listen on ${args.host}:${listenPort} (${err.code || err.message}).`);
      }
      continue;
    }

    // Port 8182 uses the configured target port; every extra port is mirrored
    // 1:1 to the real server so the miner endpoint keeps working.
    const forwardPort = listenPort === args.port ? args.targetPort : listenPort;
    const proxy = new Proxy({
      host: args.host,
      port: listenPort,
      targetHost,
      targetPort: forwardPort,
      idBase: i * 100000,
    });
    proxy.on("packet", pushPacket);
    proxy.on("status", (s) => {
      console.log(`[status]`, s);
      pushStatus(s);
    });
    try {
      await proxy.listen();
      activePorts.push(`${listenPort} -> ${targetHost}:${forwardPort}`);
    } catch (err) {
      console.error(
        `[warn] cannot listen on ${args.host}:${listenPort} (${err.code || err.message}).` +
          (listenPort < 1024 ? " Run the terminal as Administrator for ports below 1024." : "")
      );
      if (listenPort === args.port) process.exit(1);
    }
  }

  const t = getTarget();
  uiServer.listen(args.ui, "0.0.0.0", () => {
    console.log("────────────────────────────────────────────");
    console.log(" vHack API Viewer");
    console.log("───────────────────────────────────────────���");
    console.log(` Proxy listen : ${args.host}:${args.port}`);
    for (const line of activePorts) console.log(` Port map     : ${line}`);
    console.log(` Forward to   : ${t.host}:${t.port}  << MUST BE A PUBLIC IP, not 127.0.0.1`);
    if (isLoopbackIp(t.host)) {
      console.error("FATAL: forward target loopback");
      process.exit(1);
    }
    console.log(` Web UI       : http://127.0.0.1:${args.ui}`);
    console.log(` AES key      : ${getEncryptionKey().slice(0, 8)}…`);
    console.log("────────────────────────────────────────────");
  });
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
