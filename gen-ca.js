#!/usr/bin/env node
/**
 * vHack TLS CA Generator
 * -----------------------------------------------------------------------
 * Creates a local Root CA + a leaf certificate for vhack.cc so the proxy can
 * terminate (decrypt) the TLS traffic on port 6060 (NC Miner).
 *
 * Output (folder ./ca):
 *   rootCA.crt        <- INSTALL THIS on the machine running the game
 *   rootCA.key        <- secret, never share
 *   leaf.key          <- private key the proxy presents
 *   leaf.crt          <- vhack.cc cert signed by the Root CA
 *   leaf-fullchain.crt<- leaf + root (what the proxy actually serves)
 *
 * Usage:
 *   node gen-ca.js                 (generate once; keeps existing files)
 *   node gen-ca.js --force         (regenerate everything)
 *   node gen-ca.js --host vhack.cc --extra api.vhack.cc,miner.vhack.cc
 *
 * Requires openssl on PATH (bundled with Git for Windows, or install OpenSSL).
 *
 * INSTALL THE ROOT CA (Windows, Administrator):
 *   certutil -addstore -f Root ca\\rootCA.crt
 * REMOVE IT LATER:
 *   certutil -delstore Root "vHack Sniffer Root CA"
 */

const { execFileSync } = require("child_process");
const fs = require("fs");
const path = require("path");

/**
 * Find an openssl binary. On Windows, openssl is usually NOT on PATH but IS
 * bundled with Git for Windows. We probe the common Git install locations and
 * the OPENSSL env override before giving up.
 */
function findOpenssl() {
  const candidates = [];
  if (process.env.OPENSSL) candidates.push(process.env.OPENSSL);
  candidates.push("openssl"); // already on PATH?
  if (process.platform === "win32") {
    const roots = [
      process.env["ProgramFiles"] || "C:\\Program Files",
      process.env["ProgramFiles(x86)"] || "C:\\Program Files (x86)",
      process.env["LOCALAPPDATA"] ? path.join(process.env["LOCALAPPDATA"], "Programs") : null,
    ].filter(Boolean);
    for (const root of roots) {
      candidates.push(path.join(root, "Git", "usr", "bin", "openssl.exe"));
      candidates.push(path.join(root, "Git", "mingw64", "bin", "openssl.exe"));
    }
    candidates.push("C:\\Program Files\\OpenSSL-Win64\\bin\\openssl.exe");
  }
  for (const c of candidates) {
    try {
      execFileSync(c, ["version"], { stdio: ["ignore", "pipe", "pipe"] });
      return c;
    } catch {}
  }
  return null;
}

const OPENSSL_BIN = findOpenssl();

function parseArgs(argv) {
  const out = { host: "vhack.cc", extra: [], force: false, dir: "ca" };
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--host") out.host = argv[++i];
    else if (a === "--extra") out.extra = String(argv[++i] || "").split(",").map((s) => s.trim()).filter(Boolean);
    else if (a === "--dir") out.dir = argv[++i];
    else if (a === "--force") out.force = true;
  }
  return out;
}

function sh(args) {
  return execFileSync(OPENSSL_BIN || "openssl", args, { stdio: ["ignore", "pipe", "pipe"] });
}

function main() {
  const args = parseArgs(process.argv);
  const dir = path.resolve(args.dir);
  fs.mkdirSync(dir, { recursive: true });

  const p = (f) => path.join(dir, f);
  const rootKey = p("rootCA.key");
  const rootCrt = p("rootCA.crt");
  const leafKey = p("leaf.key");
  const leafCsr = p("leaf.csr");
  const leafCrt = p("leaf.crt");
  const fullChain = p("leaf-fullchain.crt");
  const extfile = p("leaf.ext");

  if (!OPENSSL_BIN) {
    console.error("[fatal] openssl not found.");
    console.error("        Tried PATH and the common Git for Windows locations.");
    console.error("        Fix it with ONE of these:");
    console.error("          1) Run this in 'Git Bash' instead of PowerShell, or");
    console.error('          2) set OPENSSL="C:\\Program Files\\Git\\usr\\bin\\openssl.exe" & node gen-ca.js');
    console.error("          (find yours with:  where.exe /R \"C:\\Program Files\\Git\" openssl.exe )");
    process.exit(1);
  }
  console.log(`[openssl] using: ${OPENSSL_BIN}`);

  const haveRoot = fs.existsSync(rootKey) && fs.existsSync(rootCrt);
  if (args.force || !haveRoot) {
    console.log("[ca] generating Root CA ...");
    sh(["genrsa", "-out", rootKey, "4096"]);
    sh([
      "req", "-x509", "-new", "-nodes", "-key", rootKey, "-sha256",
      "-days", "3650", "-out", rootCrt,
      "-subj", "/O=vHack Sniffer/CN=vHack Sniffer Root CA",
    ]);
  } else {
    console.log("[ca] reusing existing Root CA (use --force to regenerate)");
  }

  // SAN list: primary host + wildcard + any extras.
  const sans = new Set([args.host, `*.${args.host}`, ...args.extra]);
  const sanLines = [...sans].map((h, i) => `DNS.${i + 1} = ${h}`).join("\n");
  fs.writeFileSync(
    extfile,
    [
      "authorityKeyIdentifier=keyid,issuer",
      "basicConstraints=CA:FALSE",
      "keyUsage=digitalSignature,keyEncipherment",
      "extendedKeyUsage=serverAuth",
      "subjectAltName=@alt",
      "",
      "[alt]",
      sanLines,
      "",
    ].join("\n")
  );

  console.log(`[leaf] generating certificate for: ${[...sans].join(", ")}`);
  sh(["genrsa", "-out", leafKey, "2048"]);
  sh(["req", "-new", "-key", leafKey, "-out", leafCsr, "-subj", `/CN=${args.host}`]);
  sh([
    "x509", "-req", "-in", leafCsr,
    "-CA", rootCrt, "-CAkey", rootKey, "-CAcreateserial",
    "-out", leafCrt, "-days", "825", "-sha256", "-extfile", extfile,
  ]);

  fs.writeFileSync(
    fullChain,
    fs.readFileSync(leafCrt, "utf8") + fs.readFileSync(rootCrt, "utf8")
  );

  console.log("");
  console.log("✅ CA + leaf ready in ./" + args.dir);
  console.log("   Install the Root CA (Administrator PowerShell/CMD):");
  console.log(`     certutil -addstore -f Root "${rootCrt}"`);
  console.log("   Then run:");
  console.log("     node server.js --target 164.132.200.34 --ports 6060 --tls-ports 6060");
  console.log("   Remove the CA when done:");
  console.log('     certutil -delstore Root "vHack Sniffer Root CA"');
}

main();
