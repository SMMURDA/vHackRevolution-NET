#!/usr/bin/env node
/**
 * vHack DNS Watch
 * -----------------------------------------------------------------------
 * A tiny local DNS server that LOGS every hostname your PC looks up, then
 * forwards the query to a real upstream resolver so the internet keeps
 * working normally.
 *
 * Use this to discover which hostname the NC Miner screen actually contacts.
 * Anything the game resolves by name will show up here.
 *
 * Usage (Administrator terminal, port 53 is privileged):
 *   node dns-watch.js
 *   node dns-watch.js --upstream 1.1.1.1 --port 53
 *   node dns-watch.js --only vhack        (only log names containing "vhack")
 *
 * Then point Windows at it:
 *   netsh interface ip set dns name="Wi-Fi" static 127.0.0.1
 *   ipconfig /flushdns
 *
 * Restore afterwards:
 *   netsh interface ip set dns name="Wi-Fi" dhcp
 *   ipconfig /flushdns
 *
 * IMPORTANT: a hostname listed in the hosts file NEVER reaches DNS, so keep
 * the `127.0.0.1 vhack.cc` line REMOVED while using this tool. Otherwise you
 * will not see vhack.cc here (that is expected, not a bug).
 */

const dgram = require("dgram");

const QTYPES = {
  1: "A",
  2: "NS",
  5: "CNAME",
  6: "SOA",
  12: "PTR",
  15: "MX",
  16: "TXT",
  28: "AAAA",
  33: "SRV",
  65: "HTTPS",
};

function parseArgs(argv) {
  const out = { upstream: "8.8.8.8", port: 53, host: "0.0.0.0", only: null };
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--upstream") out.upstream = argv[++i];
    else if (a === "--port") out.port = Number(argv[++i]);
    else if (a === "--host") out.host = argv[++i];
    else if (a === "--only") out.only = String(argv[++i] || "").toLowerCase();
  }
  return out;
}

/** Read the QNAME + QTYPE out of a DNS query packet. */
function parseQuestion(msg) {
  try {
    if (msg.length < 13) return null;
    let offset = 12;
    const labels = [];
    let guard = 0;
    while (offset < msg.length && guard++ < 128) {
      const len = msg[offset];
      if (len === 0) {
        offset += 1;
        break;
      }
      // compression pointers do not appear in a question section
      if ((len & 0xc0) === 0xc0) return null;
      labels.push(msg.slice(offset + 1, offset + 1 + len).toString("ascii"));
      offset += len + 1;
    }
    const qtype = offset + 1 < msg.length ? msg.readUInt16BE(offset) : 0;
    return { name: labels.join("."), qtype, qtypeName: QTYPES[qtype] || String(qtype) };
  } catch {
    return null;
  }
}

/** Read A / AAAA answers so you can see the resolved IP too. */
function parseAnswers(msg) {
  try {
    const qdCount = msg.readUInt16BE(4);
    const anCount = msg.readUInt16BE(6);
    if (!anCount) return [];
    let offset = 12;
    const skipName = () => {
      let guard = 0;
      while (offset < msg.length && guard++ < 128) {
        const len = msg[offset];
        if (len === 0) {
          offset += 1;
          return;
        }
        if ((len & 0xc0) === 0xc0) {
          offset += 2;
          return;
        }
        offset += len + 1;
      }
    };
    for (let i = 0; i < qdCount; i++) {
      skipName();
      offset += 4;
    }
    const out = [];
    for (let i = 0; i < anCount && offset + 10 <= msg.length; i++) {
      skipName();
      const type = msg.readUInt16BE(offset);
      const rdLength = msg.readUInt16BE(offset + 8);
      const rdStart = offset + 10;
      if (type === 1 && rdLength === 4) {
        out.push(Array.from(msg.slice(rdStart, rdStart + 4)).join("."));
      } else if (type === 5) {
        out.push("CNAME");
      }
      offset = rdStart + rdLength;
    }
    return out;
  } catch {
    return [];
  }
}

function stamp() {
  return new Date().toISOString().slice(11, 23);
}

const args = parseArgs(process.argv);
const seen = new Map();
const server = dgram.createSocket("udp4");

server.on("message", (msg, rinfo) => {
  const q = parseQuestion(msg);
  const name = q ? q.name : "(unparsed)";
  const show = !args.only || name.toLowerCase().includes(args.only);

  const upstream = dgram.createSocket("udp4");
  const timer = setTimeout(() => {
    try { upstream.close(); } catch {}
  }, 5000);

  upstream.on("message", (reply) => {
    clearTimeout(timer);
    try { server.send(reply, rinfo.port, rinfo.address); } catch {}
    if (show) {
      const ips = parseAnswers(reply);
      const count = (seen.get(name) || 0) + 1;
      seen.set(name, count);
      console.log(
        `${stamp()} [DNS] ${name}  (${q ? q.qtypeName : "?"})` +
          (ips.length ? `  -> ${ips.join(", ")}` : "") +
          (count > 1 ? `  x${count}` : "  << NEW")
      );
    }
    try { upstream.close(); } catch {}
  });

  upstream.on("error", () => {
    clearTimeout(timer);
    try { upstream.close(); } catch {}
  });

  try {
    upstream.send(msg, 53, args.upstream);
  } catch (err) {
    console.error("[upstream error]", err.message);
  }
});

server.on("error", (err) => {
  const hint =
    err.code === "EACCES"
      ? " (run the terminal as Administrator)"
      : err.code === "EADDRINUSE"
        ? " (another DNS service is using port 53)"
        : "";
  console.error(`[fatal] ${err.code || err.message}${hint}`);
  process.exit(1);
});

server.bind(args.port, args.host, () => {
  console.log("────────────────────────────────────────────");
  console.log(" vHack DNS Watch");
  console.log(` Listening : ${args.host}:${args.port} (UDP)`);
  console.log(` Upstream  : ${args.upstream}`);
  if (args.only) console.log(` Filter    : names containing "${args.only}"`);
  console.log("────────────────────────────────────────────");
  console.log(" Point Windows DNS to 127.0.0.1, then run: ipconfig /flushdns");
  console.log(" Keep the hosts line for vhack.cc REMOVED while watching.");
  console.log("");
});

process.on("SIGINT", () => {
  console.log("\n──── SUMMARY: every hostname looked up ────");
  if (!seen.size) console.log(" (nothing observed)");
  for (const [name, count] of [...seen.entries()].sort((a, b) => b[1] - a[1])) {
    console.log(` ${String(count).padStart(4)}x  ${name}`);
  }
  process.exit(0);
});
