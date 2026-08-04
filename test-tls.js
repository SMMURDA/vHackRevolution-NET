// End-to-end test of the TLS-intercept pipeline (no game needed).
// mock TLS upstream  <--TLS--  TlsProxy  <--TLS--  test client
const tls = require("tls");
const fs = require("fs");
const { TlsProxy } = require("./tls-proxy");

const UP_PORT = 16060; // pretend "real server"
const PROXY_PORT = 16061; // what the game would connect to

// A self-signed cert for the mock upstream (proxy connects with rejectUnauthorized:false).
const up = tls.createServer(
  { key: fs.readFileSync("ca/leaf.key"), cert: fs.readFileSync("ca/leaf-fullchain.crt") },
  (sock) => {
    sock.on("data", (d) => {
      // echo back a fake miner response
      sock.write(":MINERDATA::hashrate=1234::reward=5\r\n");
    });
  }
);

up.listen(UP_PORT, "127.0.0.1", () => {
  const proxy = new TlsProxy({
    host: "127.0.0.1",
    port: PROXY_PORT,
    targetHost: "127.0.0.1",
    targetPort: UP_PORT,
    serverName: "vhack.cc",
    caDir: "ca",
  });
  const seen = [];
  proxy.on("packet", (p) => {
    seen.push(p);
    console.log(`[packet] dir=${p.direction} cmd=${p.command} tls=${p.tls} framing=${p.framing} summary=${p.summary || ""}`);
  });
  proxy.on("status", (s) => console.log(`[status] ${s.type}: ${s.message}`));

  proxy.listen().then(() => {
    const client = tls.connect(
      { host: "127.0.0.1", port: PROXY_PORT, servername: "vhack.cc", ca: [fs.readFileSync("ca/rootCA.crt")] },
      () => {
        console.log(`[client] TLS up, authorized=${client.authorized} (cert trust via our CA works)`);
        client.write(":GETMINER::0\r\n");
      }
    );
    client.on("data", (d) => {
      console.log(`[client] got response: ${JSON.stringify(d.toString())}`);
      setTimeout(() => {
        const c2s = seen.filter((p) => p.direction === "C2S").length;
        const s2c = seen.filter((p) => p.direction === "S2C").length;
        console.log(`\nRESULT: captured ${c2s} C2S + ${s2c} S2C packets`);
        console.log(c2s >= 1 && s2c >= 1 ? "TEST_PASS" : "TEST_FAIL");
        process.exit(c2s >= 1 && s2c >= 1 ? 0 : 1);
      }, 300);
    });
    client.on("error", (e) => { console.error("[client error]", e.message); process.exit(1); });
  });
});

setTimeout(() => { console.error("TIMEOUT"); process.exit(1); }, 8000);
