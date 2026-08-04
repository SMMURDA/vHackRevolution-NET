#!/usr/bin/env node
/**
 * vHack Port Probe
 * -----------------------------------------------------------------------
 * Diagnostic helper for the "nc miner -> connection lost" problem.
 *
 * The hosts entry `127.0.0.1 vhack.cc` hijacks EVERY port of that hostname,
 * not just 8182. If the miner uses another port, nothing is listening there
 * and the game reports "connection lost".
 *
 * This tool listens on a wide list of candidate ports, logs every connection
 * attempt (and the first bytes sent), then transparently forwards the traffic
 * to the real server so the game keeps working while you observe.
 *
 * Usage:
 *   node port-probe.js
 *   node port-probe.js --target 1.2.3.4
 *   node port-probe.js --ports 80,443,8181,8182,8183,8184,9000
 *
 * Ports below 1024 (80/443) need an Administrator terminal on Windows.
 */

const net = require("net");
const dns = require("dns");

// 8182 = main game protocol, 6060 = NC Miner (confirmed on vhack.cc).
const DEFAULT_PORTS = [
  6060, 8182, 80, 443, 8080, 8081, 8181, 8183, 8184, 8185, 8188, 8443, 8880,
  9000, 9090, 9339, 3333, 5555, 6061, 6062, 7777,
];

function parseArgs(argv) {
  const out = { target: "vhack.cc", ports: DEFAULT_PORTS, host: "127.0.0.1" };
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--target") out.target = argv[++i];
    else if (a === "--host") out.host = argv[++i];
    else if (a === "--ports")
      out.ports = String(argv[++i] || "")
        .split(",")
        .map((v) => Number(v.trim()))
        .filter((v) => Number.isInteger(v) && v > 0 && v < 65536);
  }
  return out;
}

function resolvePublicIPv4(hostname) {
  return new Promise((resolve, reject) => {
    if (net.isIP(hostname)) {
      if (String(hostname).startsWith("127."))
        return reject(new Error("Target is loopback"));
      return resolve(hostname);
    }
    const resolver = new dns.Resolver();
    try {
      resolver.setServers(["8.8.8.8", "1.1.1.1", "9.9.9.9"]);
    } catch {}
    resolver.resolve4(hostname, (err, addrs) => {
      if (err || !addrs || !addrs.length)
        return reject(err || new Error("No A record"));
      if (String(addrs[0]).startsWith("127."))
        return reject(new Error("Public DNS returned loopback"));
      resolve(addrs[0]);
    });
  });
}

function stamp() {
  return new Date().toISOString().slice(11, 23);
}

function preview(buf) {
  const text = buf.toString("utf-8").replace(/[\r\n]+/g, " ").trim();
  const printable = text.replace(/[^\x20-\x7e]/g, ".");
  return printable.slice(0, 120);
}

async function main() {
  const args = parseArgs(process.argv);
  let targetIp;
  try {
    targetIp = await resolvePublicIPv4(args.target);
  } catch (err) {
    console.error(`[dns] failed: ${err.message}`);
    console.error("Run with: node port-probe.js --target <REAL_VHACK_IP>");
    process.exit(1);
  }
  console.log("────────────────────────────────────────────");
  console.log(" vHack Port Probe");
  console.log(` Real server : ${targetIp}`);
  console.log(` Listening   : ${args.ports.join(", ")}`);
  console.log("────────────────────────────────────────────");

  let seq = 0;
  const hits = new Map();

  for (const port of args.ports) {
    const server = net.createServer((local) => {
      const id = ++seq;
      hits.set(port, (hits.get(port) || 0) + 1);
      console.log(
        `${stamp()} [HIT] port ${port}  conn#${id}  from ${local.remoteAddress}:${local.remotePort}`
      );

      const remote = net.createConnection({ host: targetIp, port, family: 4 });
      let c2sCount = 0;
      let s2cCount = 0;

      local.setNoDelay(true);
      remote.setNoDelay(true);

      remote.on("connect", () => {
        console.log(`${stamp()} [FWD] conn#${id} -> ${targetIp}:${port} connected`);
      });

      // Log EVERY chunk in BOTH directions. Logging only the first chunk hides
      // later traffic (such as the NC Miner request) on a long-lived socket.
      local.on("data", (chunk) => {
        c2sCount++;
        console.log(
          `${stamp()} [C2S] conn#${id} p${port} #${c2sCount} ${chunk.length}B: ${preview(chunk)}`
        );
        if (!remote.destroyed) remote.write(chunk);
      });
      remote.on("data", (chunk) => {
        s2cCount++;
        console.log(
          `${stamp()} [S2C] conn#${id} p${port} #${s2cCount} ${chunk.length}B: ${preview(chunk)}`
        );
        if (!local.destroyed) local.write(chunk);
      });

      const kill = (why) => {
        if (local.destroyed && remote.destroyed) return;
        console.log(`${stamp()} [END] conn#${id} port ${port} (${why})`);
        try { local.destroy(); } catch {}
        try { remote.destroy(); } catch {}
      };
      local.on("close", () => kill(`local closed after ${c2sCount} C2S / ${s2cCount} S2C chunks`));
      remote.on("close", () => kill("remote closed"));
      local.on("error", (e) => kill(`local error ${e.code || e.message}`));
      remote.on("error", (e) => kill(`remote error ${e.code || e.message}`));
    });

    server.on("error", (err) => {
      const hint =
        err.code === "EACCES"
          ? " (run the terminal as Administrator)"
          : err.code === "EADDRINUSE"
            ? " (another app already uses this port)"
            : "";
      console.error(`[skip] port ${port}: ${err.code || err.message}${hint}`);
    });

    server.listen(port, args.host, () => {
      console.log(`[open] listening ${args.host}:${port}`);
    });
  }

  process.on("SIGINT", () => {
    console.log("\n──── SUMMARY: ports the game actually used ────");
    if (!hits.size) console.log(" (no connection observed)");
    for (const [port, count] of [...hits.entries()].sort((a, b) => b[1] - a[1])) {
      console.log(` port ${port}: ${count} connection(s)`);
    }
    console.log("Add those ports to: node server.js --ports <list>");
    process.exit(0);
  });
}

main();
