// Self-test: TLS interception + HTTP Upgrade + masked WebSocket JSON decoding.
// Run after node gen-ca.js: node test-ws-tls.js
const tls = require("tls");
const fs = require("fs");
const crypto = require("crypto");
const { TlsProxy } = require("./tls-proxy");

const UP_PORT = 16060;
const PROXY_PORT = 16061;
function textFrame(text, masked = false) {
  const body = Buffer.from(text);
  const head = [0x81, (masked ? 0x80 : 0) | body.length];
  if (!masked) return Buffer.concat([Buffer.from(head), body]);
  const mask = crypto.randomBytes(4);
  const coded = Buffer.from(body);
  for (let i = 0; i < coded.length; i++) coded[i] ^= mask[i % 4];
  return Buffer.concat([Buffer.from(head), mask, coded]);
}
const cert = fs.readFileSync("ca/leaf-fullchain.crt");
const key = fs.readFileSync("ca/leaf.key");
const root = fs.readFileSync("ca/rootCA.crt");
const upstream = tls.createServer({ key, cert }, (s) => {
  let header = Buffer.alloc(0);
  s.on("data", (d) => {
    header = Buffer.concat([header, d]);
    if (header.indexOf("\r\n\r\n") !== -1) {
      s.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
      s.write(textFrame('{"a":"load","data":[]}'));
      s.removeAllListeners("data");
    }
  });
});
upstream.listen(UP_PORT, "127.0.0.1", () => {
  const proxy = new TlsProxy({ host:"127.0.0.1", port:PROXY_PORT, targetHost:"127.0.0.1", targetPort:UP_PORT, serverName:"vhack.cc", caDir:"ca" });
  const seen = [];
  proxy.on("packet", (p) => { seen.push(p); console.log(`[packet] ${p.direction} ${p.command} ${p.plain}`); });
  proxy.listen().then(() => {
    const c = tls.connect({ host:"127.0.0.1", port:PROXY_PORT, servername:"vhack.cc", ca:[root] }, () => {
      c.write("GET / HTTP/1.1\r\nHost: vhack.cc:6060\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
    });
    let received = false;
    c.on("data", () => {
      if (!received) { received = true; setTimeout(() => c.write(textFrame('{"a":"claim","blockId":206}', true)), 20); }
    });
    setTimeout(() => {
      const ok = seen.some(p=>p.command==="WS_LOAD") && seen.some(p=>p.command==="WS_CLAIM");
      console.log(ok ? "TEST_PASS" : "TEST_FAIL");
      process.exit(ok ? 0 : 1);
    }, 500);
  });
});
setTimeout(()=>{console.error("TIMEOUT");process.exit(1);},5000);
