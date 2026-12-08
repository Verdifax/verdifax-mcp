// Case list E, group e_mcp: the TypeScript server's cases from
// business-records/case-list/E-sdks-connector-cli.md ("MCP connector"
// sections). Every test is named after its case ID. Each runs against the
// local stand-in API, the stand-in verifier or the built server; nothing
// reaches api.verdifax.com or a paid service.
//
// The once-open case E-mcp-par-15 is in test/caselist-e_mcp-open.test.mjs.
// Fixed or corrected cases: test/caselist-e_mcp-fixed.test.mjs, E-mcp-get-07, E-mcp-get-08,
// E-mcp-seal-09, E-mcp-seal-12, E-mcp-seal-32, E-mcp-http-09, E-mcp-par-08, E-mcp-par-18,
// E-mcp-pol-08, E-mcp-par-13.
// E-mcp-spec-05 is NOT-LIVE: typescript/src/tools.ts:188 writes the body with JSON.stringify, which
// leaves <, > and & as they are (see E-mcp-seal-29 below).
// E-mcp-par-04 has no TypeScript half (Go trims, Python does not).
//
// Already-fixed SUSPECT rows keep their regression tests in the existing files:
// E-mcp-grant-04: test/security.test.mjs "E-mcp-grant-04: the grants line names only the member-key tools it limits"
// E-mcp-clean-12: test/security.test.mjs "E-mcp-clean-12: two keys that read the same once cleaned are refused, never silently merged"
// E-mcp-vrec-23: test/tools.test.mjs "E-mcp-vrec-23: a verifier replaced while the server runs is named by its new version"
// E-mcp-seal-30: test/tools.test.mjs "D-connector-22: a signed non-canonical JSON payload gives a record that verifies with payload_text_hash"

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createPrivateKey, createPublicKey, verify as verifySignature } from "node:crypto";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { request as httpRequest } from "node:http";
import { createServer as createNetServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { after, test } from "node:test";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { CallToolResultSchema } from "@modelcontextprotocol/sdk/types.js";
import { requestSignaturePreimageV2 } from "verdifax";

import { Redactor, cleanString } from "../dist/clean.js";
import { DEFAULT_BASE_URL, loadConfig, loadRequestKey, secretsOf } from "../dist/config.js";
import { contract } from "../dist/contract.js";
import { StartupError } from "../dist/errors.js";
import { startHttp } from "../dist/http.js";
import { sha256Hex } from "../dist/seal.js";
import { createServer } from "../dist/server.js";
import { parseArgs, prepare } from "../dist/startup.js";
import { findVerifier } from "../dist/verifier.js";
import {
  connect, config, fakeAPI, fakeVerifier, keyCheck, parseResult, workdir,
  FEED_KEY, MEMBER_KEY,
} from "./helpers.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const MAIN = join(here, "..", "dist", "main.js");
const SEAL_ARGS = { program_id: "a".repeat(64), route_id: "claims/review", registry_record_hash: "b".repeat(64), payload_text: "Approve claim 7." };
const PKCS8 = Buffer.from("302e020100300506032b657004220420", "hex");

// Temp folders made here are removed at the end.
const temps = [];
function tmp(prefix) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  temps.push(dir);
  return dir;
}
function wd() {
  const dir = workdir();
  temps.push(dir);
  return dir;
}
after(() => {
  for (const dir of temps) rmSync(dir, { recursive: true, force: true });
});

function cleanEnv(extra = {}) {
  const out = {};
  for (const [k, v] of Object.entries(process.env)) if (!k.startsWith("VERDIFAX_")) out[k] = v;
  return { ...out, ...extra };
}

function runMain(args, extraEnv = {}) {
  return spawnSync(process.execPath, [MAIN, ...args], { env: cleanEnv(extraEnv), encoding: "utf8", timeout: 30000 });
}

function keyFile(content, mode = 0o600) {
  const dir = tmp("verdifax-mcp-cl-key-");
  const path = join(dir, "request.key");
  writeFileSync(path, content);
  chmodSync(path, mode);
  return path;
}

function script(body) {
  const dir = tmp("verdifax-mcp-cl-bin-");
  const path = join(dir, "verdifax-verify");
  writeFileSync(path, `#!/bin/sh\n${body}\n`);
  chmodSync(path, 0o755);
  return path;
}

async function callRaw(client, name, args) {
  return client.callTool({ name, arguments: args });
}

async function refused(client, name, args) {
  const res = await callRaw(client, name, args);
  assert.equal(res.isError, true, `${name} ${JSON.stringify(args).slice(0, 200)} was not refused: ${JSON.stringify(res).slice(0, 300)}`);
  return parseResult(res).error;
}

async function schemaRefused(client, name, args) {
  const error = await refused(client, name, args);
  assert.match(error, /^Refused: /, error);
  assert.doesNotMatch(error, /did not grant/, error);
  return error;
}

async function accepted(client, name, args) {
  const res = await callRaw(client, name, args);
  assert.ok(!res.isError, `${name} ${JSON.stringify(args).slice(0, 200)}: ${JSON.stringify(res).slice(0, 300)}`);
  return res.structuredContent;
}

/** Not refused by the input schema: either it ran, or it failed later for
 *  another reason (no such file and so on). */
async function passesSchema(client, name, args) {
  const res = await callRaw(client, name, args);
  if (res.isError) assert.doesNotMatch(parseResult(res).error, /^Refused: \//, `${name}: refused by the schema`);
  return res;
}

async function sealServer(handler) {
  const api = await fakeAPI((e) => (e.path === "/execute" ? handler(e) : keyCheck(e)));
  const { client } = await connect({ config: config({ baseURL: api.baseURL, apiKey: MEMBER_KEY }), grants: { grantedTools: null } });
  return { api, client };
}

const okSeal = () => ({ status: 200, body: { ok: true, run_id: 1, record_hash: "9".repeat(64) } });

// ---------------------------------------------------------------- startup

test("E-mcp-start-02: VERDIFAX_APPROVER_KEY_FILE in the environment stops the server, exit 1", () => {
  assert.throws(() => loadConfig({ VERDIFAX_APPROVER_KEY_FILE: "/tmp/approver.key" }), (err) => err instanceof StartupError && err.message.startsWith("VERDIFAX_APPROVER_KEY_FILE is set."));
  const run = runMain([], { VERDIFAX_APPROVER_KEY_FILE: "/tmp/approver.key" });
  assert.equal(run.status, 1);
  assert.match(run.stderr, /^verdifax-mcp: VERDIFAX_APPROVER_KEY_FILE is set\. This server never loads an approver key\./);
});

test("E-mcp-start-04: two or three refused variables are refused, the first in sorted order named", () => {
  const sorted = Object.keys(contract.implementation.refused_environment).sort();
  for (const names of [["VERDIFAX_OWNER_KEY", "VERDIFAX_APPROVER_KEY"], ["VERDIFAX_OWNER_KEY", "VERDIFAX_APPROVER_KEY_FILE", "VERDIFAX_APPROVER_KEY"]]) {
    const env = Object.fromEntries(names.map((n) => [n, "x"]));
    const first = sorted.find((n) => names.includes(n));
    assert.throws(() => loadConfig(env), (err) => err instanceof StartupError && err.message.startsWith(`${first} is set.`));
  }
});

test("E-mcp-start-05: a refused variable holding only spaces counts as unset and the server starts", () => {
  const cfg = loadConfig({ VERDIFAX_APPROVER_KEY: "   ", VERDIFAX_APPROVER_KEY_FILE: " \t ", VERDIFAX_OWNER_KEY: "  " });
  assert.equal(cfg.baseURL, DEFAULT_BASE_URL);
});

test("E-mcp-start-10: the same key in both slots is refused before any request", async () => {
  const api = await fakeAPI((e) => keyCheck(e));
  try {
    await assert.rejects(prepare({ VERDIFAX_BASE_URL: api.baseURL, VERDIFAX_API_KEY: MEMBER_KEY, VERDIFAX_FEED_KEY: MEMBER_KEY }), /hold the same key/);
    assert.equal(api.requests.length, 0);
  } finally {
    await api.close();
  }
});

test("E-mcp-start-11: /stats answering 401 or 500 stops the server with the server's message", async () => {
  for (const status of [401, 500]) {
    const api = await fakeAPI(() => ({ status, body: { ok: false, error: `nope ${status}` } }));
    try {
      await assert.rejects(prepare({ VERDIFAX_BASE_URL: api.baseURL, VERDIFAX_API_KEY: MEMBER_KEY }), (err) => {
        assert.ok(err instanceof StartupError);
        assert.equal(err.message, `The Verdifax API refused VERDIFAX_API_KEY (HTTP ${status}): nope ${status}`);
        return true;
      });
    } finally {
      await api.close();
    }
  }
});

async function closedPort() {
  const srv = createNetServer();
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const { port } = srv.address();
  await new Promise((r) => srv.close(r));
  return port;
}

test("E-mcp-start-12: an API that cannot be reached stops the server with a 'could not be reached' reason", async () => {
  const port = await closedPort();
  await assert.rejects(prepare({ VERDIFAX_BASE_URL: `http://127.0.0.1:${port}`, VERDIFAX_API_KEY: MEMBER_KEY }), (err) => {
    assert.ok(err instanceof StartupError);
    assert.match(err.message, /could not be reached/);
    return true;
  });
});

test("E-mcp-start-13: a redirect from /stats is refused and never followed", async () => {
  let followed = false;
  const api = await fakeAPI((e) => {
    if (e.path === "/elsewhere") {
      followed = true;
      return { status: 200, body: { ok: true } };
    }
    return { status: 302, body: "", headers: { Location: "/elsewhere" } };
  });
  try {
    await assert.rejects(prepare({ VERDIFAX_BASE_URL: api.baseURL, VERDIFAX_API_KEY: MEMBER_KEY }), StartupError);
    assert.equal(followed, false);
  } finally {
    await api.close();
  }
});

test("E-mcp-start-14: a /stats answer larger than 4 MiB stops the server", async () => {
  const big = JSON.stringify({ ok: true, pad: "x".repeat(contract.implementation.limits.max_answer_bytes + 10) });
  const api = await fakeAPI(() => ({ status: 200, body: big }));
  try {
    await assert.rejects(prepare({ VERDIFAX_BASE_URL: api.baseURL, VERDIFAX_API_KEY: MEMBER_KEY }), (err) => {
      assert.ok(err instanceof StartupError);
      assert.match(err.message, /larger than this server accepts/);
      return true;
    });
  } finally {
    await api.close();
  }
});

test("E-mcp-start-16: a feed key alone runs only the feed check; feed tools work and member tools refuse", async () => {
  const api = await fakeAPI((e) => {
    if (e.path === "/signals") return { status: 200, body: { events: [], next_after: 0, newest: 0 } };
    return keyCheck(e);
  });
  try {
    const ready = await prepare({ VERDIFAX_BASE_URL: api.baseURL, VERDIFAX_FEED_KEY: FEED_KEY });
    assert.deepEqual(api.requests.map((r) => `${r.method} ${r.path} ${r.key === FEED_KEY ? "feed" : r.key}`), ["GET /stats feed"]);
    const { client } = await connect(ready);
    await accepted(client, "read_feed", {});
    await accepted(client, "list_pending_signoffs", {});
    assert.match(await refused(client, "get_record", { run_id: 1 }), /VERDIFAX_API_KEY is not set/);
    assert.match(await refused(client, "seal_decision", SEAL_ARGS), /VERDIFAX_API_KEY is not set/);
  } finally {
    await api.close();
  }
});

test("E-mcp-start-21: a grants header sent more than once is joined into one list", async () => {
  const api = await fakeAPI((e) => keyCheck(e, { "X-Verdifax-Allowed-Tools": ["get_record", "list_records, get_signoffs"] }));
  try {
    const ready = await prepare({ VERDIFAX_BASE_URL: api.baseURL, VERDIFAX_API_KEY: MEMBER_KEY });
    assert.deepEqual(ready.grants.grantedTools, ["get_record", "list_records", "get_signoffs"]);
  } finally {
    await api.close();
  }
});

test("E-mcp-start-22: a request key file without VERDIFAX_API_KEY is refused at start", () => {
  const path = keyFile(Buffer.alloc(32, 1));
  assert.throws(() => loadConfig({ VERDIFAX_REQUEST_KEY_FILE: path }), /VERDIFAX_REQUEST_KEY_FILE is set but VERDIFAX_API_KEY is not/);
});

test("E-mcp-start-23: a relative request key file path is refused at start", () => {
  assert.throws(() => loadConfig({ VERDIFAX_API_KEY: MEMBER_KEY, VERDIFAX_REQUEST_KEY_FILE: "keys/request.key" }), /absolute path/);
});

test("E-mcp-start-24: a missing request key file, a folder or a device is refused at start", () => {
  const dir = tmp("verdifax-mcp-cl-keydir-");
  chmodSync(dir, 0o700);
  for (const path of [join(dir, "missing.key"), dir, "/dev/null"]) {
    assert.throws(() => loadConfig({ VERDIFAX_API_KEY: MEMBER_KEY, VERDIFAX_REQUEST_KEY_FILE: path }), StartupError, path);
  }
});

test("E-mcp-start-26: a request key file larger than 1024 bytes is refused at start", () => {
  const path = keyFile("a".repeat(1025));
  assert.throws(() => loadConfig({ VERDIFAX_API_KEY: MEMBER_KEY, VERDIFAX_REQUEST_KEY_FILE: path }), /too large/);
  // 1024 bytes is not refused for size (it is refused as no key form).
  const edge = keyFile("a".repeat(1024));
  assert.throws(() => loadConfig({ VERDIFAX_API_KEY: MEMBER_KEY, VERDIFAX_REQUEST_KEY_FILE: edge }), /32-byte private key/);
});

test("E-mcp-start-28: a request key in uppercase hex loads, and both hex cases are redacted", () => {
  const raw = Buffer.from("0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0", "hex");
  const cfg = loadConfig({ VERDIFAX_API_KEY: MEMBER_KEY, VERDIFAX_REQUEST_KEY_FILE: keyFile(raw.toString("hex").toUpperCase() + "\n") });
  assert.deepEqual(Buffer.from(cfg.requestKey), raw);
  const redactor = new Redactor(secretsOf(cfg));
  const text = redactor.text(`a ${raw.toString("hex")} b ${raw.toString("hex").toUpperCase()} c`);
  assert.equal(text, "a [redacted] b [redacted] c");
});

test("E-mcp-start-29: a request key file holding anything else is refused at start", () => {
  for (const content of [Buffer.alloc(31, 1), Buffer.alloc(33, 1), "a".repeat(63), "g".repeat(64), Buffer.alloc(31, 1).toString("base64"), "{}"]) {
    assert.throws(() => loadConfig({ VERDIFAX_API_KEY: MEMBER_KEY, VERDIFAX_REQUEST_KEY_FILE: keyFile(content) }), /32-byte private key/);
  }
});

test("E-mcp-start-30: a request key file on Windows is refused (platform simulated)", () => {
  const path = keyFile(Buffer.alloc(32, 1));
  const real = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { value: "win32", configurable: true });
  try {
    assert.throws(() => loadRequestKey(path), /supported on Linux and macOS, where its permissions can be checked/);
  } finally {
    Object.defineProperty(process, "platform", real);
  }
});

test("E-mcp-start-31: with no base URL the contract default is used", () => {
  assert.equal(loadConfig({}).baseURL, "https://api.verdifax.com");
  assert.ok(contract.implementation.environment.VERDIFAX_BASE_URL.includes("defaults to https://api.verdifax.com"));
});

test("E-mcp-start-32: VERDIFAX_API_URL is used when VERDIFAX_BASE_URL is unset or empty", () => {
  assert.equal(loadConfig({ VERDIFAX_API_URL: "http://127.0.0.1:9090" }).baseURL, "http://127.0.0.1:9090");
  assert.equal(loadConfig({ VERDIFAX_BASE_URL: "", VERDIFAX_API_URL: "http://127.0.0.1:9090" }).baseURL, "http://127.0.0.1:9090");
  assert.equal(loadConfig({ VERDIFAX_BASE_URL: "https://a.example", VERDIFAX_API_URL: "http://127.0.0.1:9090" }).baseURL, "https://a.example");
});

test("E-mcp-start-35: a base URL with a query or fragment is refused at start", () => {
  for (const url of ["https://api.verdifax.com/?x=1", "https://api.verdifax.com/#top"]) {
    assert.throws(() => loadConfig({ VERDIFAX_BASE_URL: url }), /query or fragment/);
  }
});

test("E-mcp-start-36: a base URL with another scheme is refused at start", () => {
  for (const url of ["ftp://api.verdifax.com", "file:///etc/passwd", "ws://127.0.0.1:1"]) {
    assert.throws(() => loadConfig({ VERDIFAX_BASE_URL: url }), /must use https/);
  }
});

test("E-mcp-start-37: a base URL that is not a URL is refused at start", () => {
  for (const url of ["api.verdifax.com", "not a url", "https://"]) {
    assert.throws(() => loadConfig({ VERDIFAX_BASE_URL: url }), /is not a URL/);
  }
});

test("E-mcp-start-40: a relative, missing or non-folder working folder is refused; a symlinked folder is resolved", () => {
  const base = tmp("verdifax-mcp-cl-wd-");
  writeFileSync(join(base, "file.txt"), "x");
  mkdirSync(join(base, "real"));
  symlinkSync(join(base, "real"), join(base, "link"));
  assert.throws(() => loadConfig({ VERDIFAX_MCP_WORKDIR: "records" }), /absolute path/);
  assert.throws(() => loadConfig({ VERDIFAX_MCP_WORKDIR: join(base, "missing") }), /does not exist/);
  assert.throws(() => loadConfig({ VERDIFAX_MCP_WORKDIR: join(base, "file.txt") }), /not a folder/);
  assert.equal(loadConfig({ VERDIFAX_MCP_WORKDIR: join(base, "link") }).workdir, join(base, "real"));
});

test("E-mcp-start-41: a relative verifier path is refused at start", () => {
  assert.throws(() => loadConfig({ VERDIFAX_VERIFY_PATH: "bin/verdifax-verify" }), /VERDIFAX_VERIFY_PATH must be an absolute path/);
});

test("E-mcp-start-42: an HTTP token shorter than 32 characters is refused at start; 32 is accepted", () => {
  assert.throws(() => loadConfig({ VERDIFAX_MCP_HTTP_TOKEN: "t".repeat(31) }), /at least 32 characters/);
  assert.equal(loadConfig({ VERDIFAX_MCP_HTTP_TOKEN: "t".repeat(32) }).httpToken, "t".repeat(32));
});

test("E-mcp-start-43: --version prints the name, version and language and exits 0", () => {
  const run = runMain(["--version"]);
  assert.equal(run.status, 0, run.stderr);
  assert.equal(run.stdout, "verdifax-mcp 0.1.0 (typescript)\n");
});

test("E-mcp-start-44: --help prints the usage and exits", () => {
  for (const flag of ["--help", "-h"]) {
    const run = runMain([flag]);
    assert.equal(run.status, 0, run.stderr);
    assert.match(run.stdout, /^usage: verdifax-mcp \[--http\] \[--host HOST\] \[--port PORT\] \[--version\]/);
  }
});

test("E-mcp-start-45: an unknown argument is refused with exit 1", () => {
  const run = runMain(["--nope"]);
  assert.equal(run.status, 1);
  assert.match(run.stderr, /^verdifax-mcp: unknown argument --nope/);
});

test("E-mcp-start-46: --port 0, 65536 or not a number is refused", () => {
  for (const port of ["0", "65536", "abc", "-1", "80.5"]) {
    assert.throws(() => parseArgs(["--http", "--port", port]), /--port must be 1 to 65535/, port);
  }
  assert.equal(parseArgs(["--http", "--port", "65535"]).port, 65535);
  assert.equal(parseArgs(["--http", "--port", "1"]).port, 1);
});

test("E-mcp-start-47: --host or --port without --http is refused", () => {
  assert.throws(() => parseArgs(["--host", "127.0.0.1"]), /apply only with --http/);
  assert.throws(() => parseArgs(["--port", "8080"]), /apply only with --http/);
  const run = runMain(["--port", "8080"]);
  assert.equal(run.status, 1);
  assert.match(run.stderr, /^verdifax-mcp: --host and --port apply only with --http/);
});

test("E-mcp-start-48: every startup refusal is printed as 'verdifax-mcp: <message>' with exit code 1", () => {
  const cases = [
    [[], { VERDIFAX_OWNER_KEY: "x" }, "VERDIFAX_OWNER_KEY is set."],
    [[], { VERDIFAX_BASE_URL: "http://api.verdifax.com" }, "VERDIFAX_BASE_URL must use https"],
    [[], { VERDIFAX_MCP_WORKDIR: "relative" }, "VERDIFAX_MCP_WORKDIR must be an absolute path"],
    [["--port", "1"], {}, "--host and --port apply only with --http"],
  ];
  for (const [args, env, message] of cases) {
    const run = runMain(args, env);
    assert.equal(run.status, 1, message);
    assert.ok(run.stderr.startsWith(`verdifax-mcp: ${message}`), run.stderr);
  }
});

// ---------------------------------------------------------------- grants

test("E-mcp-grant-05: read_feed and list_pending_signoffs run with the feed key when not in the grants list", async () => {
  const api = await fakeAPI((e) => (e.path === "/signals" ? { status: 200, body: { events: [], next_after: 0, newest: 0 } } : keyCheck(e)));
  try {
    const { client } = await connect({ config: config({ baseURL: api.baseURL, apiKey: MEMBER_KEY, feedKey: FEED_KEY }), grants: { grantedTools: ["get_record"] } });
    await accepted(client, "read_feed", {});
    await accepted(client, "list_pending_signoffs", {});
    const feedCalls = api.requests.filter((r) => r.path === "/signals");
    assert.equal(feedCalls.length, 2);
    assert.ok(feedCalls.every((r) => r.key === FEED_KEY));
  } finally {
    await api.close();
  }
});

test("E-mcp-grant-06: prepare_signoff runs when not in the grants list and uses no key", async () => {
  const api = await fakeAPI((e) => keyCheck(e));
  try {
    const { client } = await connect({ config: config({ baseURL: api.baseURL, apiKey: MEMBER_KEY }), grants: { grantedTools: ["get_record"] } });
    const out = await accepted(client, "prepare_signoff", { kind: "record", run_id: 3, digest: "c".repeat(64), decision: "approve" });
    assert.match(out.command, /sign_off/);
    assert.equal(api.requests.length, 0);
  } finally {
    await api.close();
  }
});

// ---------------------------------------------------------------- HTTP mode

function rawPost(port, path, { host, headers = {}, body = "{}" } = {}) {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      { host: "127.0.0.1", port, path, method: "POST", headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", ...(host ? { Host: host } : {}), ...headers } },
      (res) => {
        let text = "";
        res.on("data", (c) => (text += c));
        res.on("end", () => resolve({ status: res.statusCode, text }));
      },
    );
    req.on("error", reject);
    req.end(body);
  });
}

const INITIALIZE = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } } });
const newServer = () => createServer({ config: config(), grants: { grantedTools: null } });

test("E-mcp-http-03: a host beyond this machine with a token of 32 or more characters starts; every request needs the token", async () => {
  const token = "k".repeat(32);
  // "::ffff:127.0.0.1" is not a loopback name to the server, so it takes the
  // beyond-this-machine path, while the socket stays on this machine.
  const http = await startHttp({ host: "::ffff:127.0.0.1", port: 0, token, newServer });
  const { port } = http.address();
  try {
    assert.equal((await rawPost(port, "/mcp", { body: INITIALIZE })).status, 401);
    assert.equal((await rawPost(port, "/mcp", { body: INITIALIZE, headers: { Authorization: "Bearer " + "x".repeat(32) } })).status, 401);
    const client = new Client({ name: "http-test", version: "1" });
    await client.connect(new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${port}/mcp`), { requestInit: { headers: { Authorization: `Bearer ${token}` } } }));
    assert.deepEqual((await client.listTools()).tools, contract.tools);
    await client.close();
  } finally {
    await new Promise((r) => http.close(r));
  }
});

test("E-mcp-http-06: a request to a path other than /mcp gets 404", async () => {
  const http = await startHttp({ host: "127.0.0.1", port: 0, newServer });
  const { port } = http.address();
  try {
    for (const path of ["/", "/mcp/", "/other", "/mcpx"]) assert.equal((await rawPost(port, path, { body: INITIALIZE })).status, 404, path);
  } finally {
    await new Promise((r) => http.close(r));
  }
});

test("E-mcp-http-07: a loopback listener refuses a Host header naming another machine with 403", async () => {
  const http = await startHttp({ host: "127.0.0.1", port: 0, newServer });
  const { port } = http.address();
  try {
    const rebound = await rawPost(port, "/mcp", { host: `evil.example:${port}`, body: INITIALIZE });
    assert.equal(rebound.status, 403, rebound.text);
    const local = await rawPost(port, "/mcp", { host: `127.0.0.1:${port}`, body: INITIALIZE });
    assert.equal(local.status, 200, local.text);
  } finally {
    await new Promise((r) => http.close(r));
  }
});

test("E-mcp-http-08: an unknown session id, or a GET without a session, gets 404 'unknown session'", async () => {
  const http = await startHttp({ host: "127.0.0.1", port: 0, newServer });
  const { port } = http.address();
  try {
    const unknown = await rawPost(port, "/mcp", { headers: { "Mcp-Session-Id": "no-such-session" }, body: INITIALIZE });
    assert.equal(unknown.status, 404);
    assert.deepEqual(JSON.parse(unknown.text), { error: "unknown session" });
    const get = await fetch(`http://127.0.0.1:${port}/mcp`, { headers: { Accept: "text/event-stream" } });
    assert.equal(get.status, 404);
    assert.deepEqual(await get.json(), { error: "unknown session" });
  } finally {
    await new Promise((r) => http.close(r));
  }
});

// ---------------------------------------------------------------- paths

async function verifierClient(extra = {}) {
  const dir = wd();
  const verifier = fakeVerifier();
  temps.push(dirname(verifier.path));
  const { client } = await connect({ config: config({ workdir: dir, verifierPath: verifier.path, ...extra }), grants: { grantedTools: null } });
  return { client, dir, verifier };
}

async function withArgsFile(verifier, fn) {
  process.env.FAKE_VERIFY_ARGS_FILE = verifier.argsFile;
  try {
    return await fn(() => readFileSync(verifier.argsFile, "utf8").trim().split("\n"));
  } finally {
    delete process.env.FAKE_VERIFY_ARGS_FILE;
    delete process.env.FAKE_VERIFY_EXIT;
    delete process.env.FAKE_VERIFY_STDOUT_FILE;
    delete process.env.FAKE_VERIFY_STDERR;
  }
}

test("E-mcp-path-05: a path starting with a backslash or a drive letter is refused", async () => {
  const { client, verifier } = await verifierClient();
  await withArgsFile(verifier, async () => {
    for (const path of ["\\records\\bundle.json", "\\\\server\\share\\x.json", "C:records/bundle.json", "c:\\x.json"]) {
      assert.match(await refused(client, "verify_record", { path }), /must be a path relative to the working folder/, path);
    }
  });
});

test("E-mcp-path-06: a path using backslashes with .. segments is refused", async () => {
  const { client } = await verifierClient();
  for (const path of ["a\\..\\..\\x", "records\\..\\..\\etc\\passwd", "records/..\\..\\x"]) {
    assert.match(await refused(client, "verify_record", { path }), /must not hold a \.\. segment/, path);
  }
});

test("E-mcp-path-08: a symlink inside the folder pointing inside it is accepted", async () => {
  const { client, dir, verifier } = await verifierClient();
  symlinkSync(join(dir, "records", "bundle.json"), join(dir, "inside-link.json"));
  await withArgsFile(verifier, async (args) => {
    const out = await accepted(client, "verify_record", { path: "inside-link.json" });
    assert.equal(out.outcome, "verified");
    assert.equal(args().at(-1), join(dir, "records", "bundle.json"));
  });
});

test("E-mcp-path-12: path tools with no working folder set get a plain refusal", async () => {
  const verifier = fakeVerifier();
  temps.push(dirname(verifier.path));
  const api = await fakeAPI((e) => keyCheck(e));
  try {
    const { client } = await connect({ config: config({ baseURL: api.baseURL, apiKey: MEMBER_KEY, verifierPath: verifier.path }), grants: { grantedTools: null } });
    for (const [name, args] of [["verify_record", { path: "x.json" }], ["verify_feed", { path: "x.json" }], ["test_policy", { inputs: {}, document_path: "p.json" }]]) {
      assert.equal(await refused(client, name, args), "VERDIFAX_MCP_WORKDIR is not set, so this server reads no files");
    }
    assert.equal(api.requests.length, 0);
  } finally {
    await api.close();
  }
});

test("E-mcp-path-13: a path of 1024 characters passes the schema; 1025 and empty are refused by it", async () => {
  const { client } = await verifierClient();
  const segment = "d".repeat(200) + "/";
  let path1024 = segment.repeat(5);
  path1024 += "f".repeat(1024 - path1024.length);
  assert.equal(path1024.length, 1024);
  const res = await passesSchema(client, "verify_record", { path: path1024 });
  assert.equal(res.isError, true); // no such file in the folder, but not a schema refusal
  assert.match(parseResult(res).error, /names no file in the working folder/);
  assert.match(await schemaRefused(client, "verify_record", { path: path1024 + "f" }), /must NOT have more than 1024 characters/);
  assert.match(await schemaRefused(client, "verify_record", { path: "" }), /must NOT have fewer than 1 characters/);
});

test("E-mcp-path-14: a Unicode file name is accepted and passed unchanged", async () => {
  const { client, dir, verifier } = await verifierClient();
  writeFileSync(join(dir, "café.json"), "{}");
  await withArgsFile(verifier, async (args) => {
    const out = await accepted(client, "verify_record", { path: "café.json" });
    assert.equal(args().at(-1), join(dir, "café.json"));
    assert.equal(out.arguments.at(-1), join(dir, "café.json"));
  });
});

test("E-mcp-path-16: a sign-off or approver key path outside the folder is refused before the verifier runs", async () => {
  const { client, verifier } = await verifierClient();
  const outside = tmp("verdifax-mcp-cl-out-");
  writeFileSync(join(outside, "k.txt"), "AAAA");
  await withArgsFile(verifier, async () => {
    for (const field of ["signoff_path", "signoff_history_path", "approver_public_key_path"]) {
      for (const bad of ["../k.txt", join(outside, "k.txt"), "records/../../k.txt"]) {
        await refused(client, "verify_record", { path: "records/bundle.json", [field]: bad });
      }
    }
    assert.throws(() => readFileSync(verifier.argsFile), /ENOENT/, "the verifier never ran");
  });
});

// ---------------------------------------------------------------- cleaning and redaction

const LISTED = [
  ...Array.from({ length: 159 - 127 + 1 }, (_, i) => 127 + i),
  0x034f, 0x061c, 0x115f, 0x1160, 0x17b4, 0x17b5, 0x180b, 0x180c, 0x180d, 0x180e, 0x180f, 0x3164, 0xffa0,
  ...Array.from({ length: 0xfffb - 0xfff0 + 1 }, (_, i) => 0xfff0 + i),
  ...Array.from({ length: 0x1d17a - 0x1d173 + 1 }, (_, i) => 0x1d173 + i),
  ...Array.from({ length: 16 }, (_, i) => 0xfe00 + i),
  0xd800, 0xdbff, 0xdc00, 0xdfff,
];

test("E-mcp-clean-09: the listed ranges outside the hostile vector are removed", async () => {
  for (const cp of LISTED) {
    const ch = cp >= 0xd800 && cp <= 0xdfff ? String.fromCharCode(cp) : String.fromCodePoint(cp);
    assert.equal(cleanString(`a${ch}b`), "ab", `U+${cp.toString(16)}`);
  }
  const all = LISTED.map((cp) => (cp >= 0xd800 && cp <= 0xdfff ? String.fromCharCode(cp) : String.fromCodePoint(cp))).join("x");
  const api = await fakeAPI((e) => (e.path === "/runs/9/artifacts" ? { status: 200, body: JSON.stringify({ note: all }) } : keyCheck(e)));
  try {
    const { client } = await connect({ config: config({ baseURL: api.baseURL, apiKey: MEMBER_KEY }), grants: { grantedTools: null } });
    const out = await accepted(client, "get_record", { run_id: 9 });
    assert.equal(out.record.note, "x".repeat(LISTED.length - 1));
  } finally {
    await api.close();
  }
});

test("E-mcp-clean-10: a format character not on the list (U+1BCA0 to U+1BCA3) is kept", () => {
  for (let cp = 0x1bca0; cp <= 0x1bca3; cp++) {
    const s = `a${String.fromCodePoint(cp)}b`;
    assert.equal(cleanString(s), s);
    assert.equal(new Redactor([]).value({ k: s }).k, s);
  }
});

test("E-mcp-clean-11: object keys holding hidden characters are cleaned too", async () => {
  const api = await fakeAPI((e) => (e.path === "/runs/4/artifacts" ? { status: 200, body: JSON.stringify({ "ke\u200by": { "in\u202ener\u0007": 1 }, "line\nbreak": 2 }) } : keyCheck(e)));
  try {
    const { client } = await connect({ config: config({ baseURL: api.baseURL, apiKey: MEMBER_KEY }), grants: { grantedTools: null } });
    const out = await accepted(client, "get_record", { run_id: 4 });
    assert.deepEqual(out.record, { key: { inner: 1 }, "line break": 2 });
  } finally {
    await api.close();
  }
});

test("E-mcp-clean-15: the HTTP bearer token appearing in an answer is redacted", async () => {
  const token = "T0ken-" + "z".repeat(30);
  const api = await fakeAPI((e) => (e.path === "/runs/2/artifacts" ? { status: 200, body: { echo: `token=${token}` } } : keyCheck(e)));
  try {
    const { client } = await connect({ config: config({ baseURL: api.baseURL, apiKey: MEMBER_KEY, httpToken: token }), grants: { grantedTools: null } });
    const out = await accepted(client, "get_record", { run_id: 2 });
    assert.equal(out.record.echo, "token=[redacted]");
  } finally {
    await api.close();
  }
});

test("E-mcp-clean-16: a request key written as uppercase hex in an answer is redacted", async () => {
  const key = Buffer.from("a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90", "hex");
  const upper = key.toString("hex").toUpperCase();
  const api = await fakeAPI((e) => (e.path === "/runs/2/artifacts" ? { status: 200, body: { echo: `k ${upper} k` } } : keyCheck(e)));
  try {
    const { client } = await connect({ config: config({ baseURL: api.baseURL, apiKey: MEMBER_KEY, requestKey: key }), grants: { grantedTools: null } });
    const out = await accepted(client, "get_record", { run_id: 2 });
    assert.equal(out.record.echo, "k [redacted] k");
  } finally {
    await api.close();
  }
});

test("E-mcp-clean-17: a configured secret shorter than 8 characters is not used as a redaction pattern", () => {
  const redactor = new Redactor(["short7!", "abc"]);
  assert.equal(redactor.text("short7! abc"), "short7! abc");
  assert.equal(new Redactor(["eight888"]).text("eight888"), "[redacted]");
});

test("E-mcp-clean-18: when one secret contains another, the longest is replaced first", () => {
  const redactor = new Redactor(["abcdefgh", "abcdefgh12345678"]);
  assert.equal(redactor.text("abcdefgh12345678 and abcdefgh"), "[redacted] and [redacted]");
  const reversed = new Redactor(["abcdefgh12345678", "abcdefgh"]);
  assert.equal(reversed.text("xabcdefgh12345678x"), "x[redacted]x");
});

test("E-mcp-clean-19: a secret split by a zero-width character in an answer is still caught", async () => {
  const split = MEMBER_KEY.slice(0, 10) + "\u200b" + MEMBER_KEY.slice(10);
  const api = await fakeAPI((e) => (e.path === "/runs/3/artifacts" ? { status: 200, body: { echo: split, [split]: 1 } } : keyCheck(e)));
  try {
    const { client } = await connect({ config: config({ baseURL: api.baseURL, apiKey: MEMBER_KEY }), grants: { grantedTools: null } });
    const res = await callRaw(client, "get_record", { run_id: 3 });
    assert.ok(!res.isError);
    assert.equal(res.structuredContent.record.echo, "[redacted]");
    assert.ok(!JSON.stringify(res).includes(MEMBER_KEY.slice(4)));
  } finally {
    await api.close();
  }
});

test("E-mcp-clean-20: a 1 MB answer string is cleaned whole, not cut", async () => {
  const unit = "abcdefg\u200b"; // 7 kept characters, one removed
  const long = unit.repeat(131072); // 1 Mi characters
  const api = await fakeAPI((e) => (e.path === "/runs/6/artifacts" ? { status: 200, body: { field: long } } : keyCheck(e)));
  try {
    const { client } = await connect({ config: config({ baseURL: api.baseURL, apiKey: MEMBER_KEY }), grants: { grantedTools: null } });
    const out = await accepted(client, "get_record", { run_id: 6 });
    assert.equal(out.record.field.length, 7 * 131072);
    assert.equal(out.record.field, "abcdefg".repeat(131072));
  } finally {
    await api.close();
  }
});

// ---------------------------------------------------------------- verify_record

test("E-mcp-vrec-09: allow_partial true passes --allow-partial", async () => {
  const { client, dir, verifier } = await verifierClient();
  await withArgsFile(verifier, async (args) => {
    await accepted(client, "verify_record", { path: "records/bundle.json", allow_partial: true });
    assert.deepEqual(args(), ["--json", "--allow-partial", join(dir, "records", "bundle.json")]);
  });
});

test("E-mcp-vrec-11: signoff_head_max_age 1h and 99999h are accepted; 0h and 100000h are refused", async () => {
  const { client, verifier } = await verifierClient();
  await withArgsFile(verifier, async (args) => {
    for (const age of ["1h", "99999h"]) {
      await accepted(client, "verify_record", { path: "records/bundle.json", signoff_head_max_age: age });
      assert.ok(args().includes(age));
    }
    for (const age of ["0h", "100000h"]) await schemaRefused(client, "verify_record", { path: "records/bundle.json", signoff_head_max_age: age });
  });
});

test("E-mcp-vrec-12: a path holding a comma passed to a comma-joined flag is refused", async () => {
  const { client, dir, verifier } = await verifierClient();
  writeFileSync(join(dir, "own,er.txt"), "AAAA");
  await withArgsFile(verifier, async () => {
    assert.match(await refused(client, "verify_feed", { path: "feed.json", owner_request_key_paths: ["own,er.txt"] }), /holds a comma/);
    assert.throws(() => readFileSync(verifier.argsFile), /ENOENT/, "the verifier never ran");
  });
});

test("E-mcp-vrec-14: a verifier file that is not executable is a plain refusal", async () => {
  const path = script("exit 0");
  chmodSync(path, 0o644);
  const { client } = await connect({ config: config({ workdir: wd(), verifierPath: path }), grants: { grantedTools: null } });
  assert.equal(await refused(client, "verify_record", { path: "records/bundle.json" }), "VERDIFAX_VERIFY_PATH does not name a program this server can run");
});

test("E-mcp-vrec-15: with no verifier path set, the verifier is found on PATH and relative PATH entries are skipped", () => {
  const relDir = tmp("verdifax-mcp-cl-rel-");
  const absDir = tmp("verdifax-mcp-cl-abs-");
  for (const d of [relDir, absDir]) {
    writeFileSync(join(d, "verdifax-verify"), "#!/bin/sh\nexit 0\n");
    chmodSync(join(d, "verdifax-verify"), 0o755);
  }
  const rel = relative(process.cwd(), relDir);
  assert.ok(!rel.startsWith("/"));
  assert.equal(findVerifier(undefined, { PATH: `${rel}:${absDir}` }), join(absDir, "verdifax-verify"));
  assert.throws(() => findVerifier(undefined, { PATH: rel }), /was not found on PATH/);
});

test("E-mcp-vrec-16: a verifier running past the time limit is killed and the answer is a plain timeout, not verified (limit shortened to 1 s)", async () => {
  const saved = contract.implementation.verifier.timeout_seconds;
  contract.implementation.verifier.timeout_seconds = 1;
  const path = script(`if [ "$1" = --version ]; then echo v; exit 0; fi\nexec sleep 5`);
  try {
    const { client } = await connect({ config: config({ workdir: wd(), verifierPath: path }), grants: { grantedTools: null } });
    const started = Date.now();
    assert.equal(await refused(client, "verify_record", { path: "records/bundle.json" }), "verdifax-verify did not finish within 1 seconds");
    assert.ok(Date.now() - started < 4000);
  } finally {
    contract.implementation.verifier.timeout_seconds = saved;
  }
  assert.equal(saved, 120);
});

test("E-mcp-vrec-17: a verifier printing more than 8 MiB is killed and refused", async () => {
  const path = script(`if [ "$1" = --version ]; then echo v; exit 0; fi\nhead -c 9000000 /dev/zero | tr '\\0' 'x'\nexit 0`);
  const { client } = await connect({ config: config({ workdir: wd(), verifierPath: path }), grants: { grantedTools: null } });
  assert.equal(await refused(client, "verify_record", { path: "records/bundle.json" }), "verdifax-verify printed more than this server accepts");
  assert.equal(contract.implementation.verifier.max_output_bytes, 8 * 1024 * 1024);
});

test("E-mcp-vrec-18: a verifier killed by a signal gives exit_code -1 and outcome unknown_exit_code", async () => {
  const path = script(`if [ "$1" = --version ]; then echo v; exit 0; fi\nkill -9 $$`);
  const { client } = await connect({ config: config({ workdir: wd(), verifierPath: path }), grants: { grantedTools: null } });
  const out = await accepted(client, "verify_record", { path: "records/bundle.json" });
  assert.equal(out.exit_code, -1);
  assert.equal(out.outcome, "unknown_exit_code");
});

test("E-mcp-vrec-20: verifier output that is not a JSON object gives report null; the outcome still comes from the exit code", async () => {
  for (const [stdout, code, outcome] of [["not json at all", "0", "verified"], ["[1,2]", "1", "failed"], ["42", "3", "partial_coverage"]]) {
    const path = script(`if [ "$1" = --version ]; then echo v; exit 0; fi\nprintf '%s' '${stdout}'\nexit ${code}`);
    const { client } = await connect({ config: config({ workdir: wd(), verifierPath: path }), grants: { grantedTools: null } });
    const out = await accepted(client, "verify_record", { path: "records/bundle.json" });
    assert.equal(out.report, null);
    assert.equal(out.outcome, outcome);
  }
});

test("E-mcp-vrec-21: verifier standard error longer than 4000 characters is cut to 4000", async () => {
  const { client, verifier } = await verifierClient();
  await withArgsFile(verifier, async () => {
    process.env.FAKE_VERIFY_STDERR = "é".repeat(5000);
    process.env.FAKE_VERIFY_EXIT = "1";
    const out = await accepted(client, "verify_record", { path: "records/bundle.json" });
    assert.equal([...out.stderr].length, 4000);
    assert.equal(out.stderr, "é".repeat(4000));
  });
});

test("E-mcp-vrec-22: the answer reports the verifier version from verdifax-verify --version", async () => {
  const path = script(`if [ "$1" = --version ]; then echo 'verdifax-verify 0.45.0+case'; exit 0; fi\necho '{}'`);
  const { client } = await connect({ config: config({ workdir: wd(), verifierPath: path }), grants: { grantedTools: null } });
  const out = await accepted(client, "verify_record", { path: "records/bundle.json" });
  assert.deepEqual(out.verifier, { path, version: "verdifax-verify 0.45.0+case" });
});

test("E-mcp-vrec-25: a verifier older than v0.38.0 without a needed flag is not verified; its own refusal comes back", async () => {
  const path = script(`if [ "$1" = --version ]; then echo 'verdifax-verify 0.37.0'; exit 0; fi\nfor a in "$@"; do if [ "$a" = --signoff-head-max-age ]; then echo 'flag provided but not defined: -signoff-head-max-age' >&2; exit 2; fi; done\necho '{}'`);
  const { client } = await connect({ config: config({ workdir: wd(), verifierPath: path }), grants: { grantedTools: null } });
  const out = await accepted(client, "verify_record", { path: "records/bundle.json", signoff_head_max_age: "24h" });
  assert.equal(out.exit_code, 2);
  assert.equal(out.outcome, "unreadable_input");
  assert.notEqual(out.outcome, "verified");
  assert.match(out.stderr, /flag provided but not defined: -signoff-head-max-age/);
});

// ---------------------------------------------------------------- verify_feed

test("E-mcp-vfeed-03: the verifier exiting 1 or 2 on a feed gives failed or unreadable_input", async () => {
  const { client, verifier } = await verifierClient();
  await withArgsFile(verifier, async () => {
    for (const [code, outcome] of [["1", "failed"], ["2", "unreadable_input"]]) {
      process.env.FAKE_VERIFY_EXIT = code;
      const out = await accepted(client, "verify_feed", { path: "feed.json" });
      assert.equal(out.outcome, outcome);
      assert.equal(out.outcome_meaning, contract.implementation.verifier.feed_exit_codes[code][1]);
    }
  });
});

test("E-mcp-vfeed-04: the verifier exiting 4 on a feed gives unknown_exit_code", async () => {
  const { client, verifier } = await verifierClient();
  await withArgsFile(verifier, async () => {
    process.env.FAKE_VERIFY_EXIT = "4";
    const out = await accepted(client, "verify_feed", { path: "feed.json" });
    assert.equal(out.outcome, "unknown_exit_code");
    assert.equal(out.exit_code, 4);
  });
});

test("E-mcp-vfeed-06: signals_after with 20 digits, uppercase hex or no colon is refused by the schema", async () => {
  const { client, verifier } = await verifierClient();
  await withArgsFile(verifier, async () => {
    for (const bad of ["1".repeat(20) + ":" + "c".repeat(64), "12:" + "C".repeat(64), "12" + "c".repeat(64), "12:" + "c".repeat(63)]) {
      await schemaRefused(client, "verify_feed", { path: "feed.json", signals_after: bad });
    }
    await accepted(client, "verify_feed", { path: "feed.json", signals_after: "1".repeat(19) + ":" + "c".repeat(64) });
  });
});

test("E-mcp-vfeed-08: owner_request_key_paths with 0 or 11 entries is refused by the schema", async () => {
  const { client } = await verifierClient();
  await schemaRefused(client, "verify_feed", { path: "feed.json", owner_request_key_paths: [] });
  await schemaRefused(client, "verify_feed", { path: "feed.json", owner_request_key_paths: Array.from({ length: 11 }, (_, i) => `k${i}.txt`) });
});

// ---------------------------------------------------------------- get_record

async function memberClient(handler, extra = {}) {
  const api = await fakeAPI((e) => handler(e) ?? keyCheck(e));
  const { client } = await connect({ config: config({ baseURL: api.baseURL, apiKey: MEMBER_KEY, feedKey: FEED_KEY, workdir: extra.workdir }), grants: { grantedTools: null } });
  return { api, client };
}

test("E-mcp-get-02: run_id 1 and 9007199254740991 are accepted; 0 and 9007199254740992 are refused by the schema", async () => {
  const { api, client } = await memberClient((e) => (e.path.endsWith("/artifacts") ? { status: 200, body: { id: e.path } } : undefined));
  try {
    assert.equal((await accepted(client, "get_record", { run_id: 1 })).record.id, "/runs/1/artifacts");
    assert.equal((await accepted(client, "get_record", { run_id: 9007199254740991 })).record.id, "/runs/9007199254740991/artifacts");
    await schemaRefused(client, "get_record", { run_id: 0 });
    await schemaRefused(client, "get_record", { run_id: 9007199254740992 });
  } finally {
    await api.close();
  }
});

test("E-mcp-get-03: run_id as a string or 1.5 is refused by the schema", async () => {
  const { api, client } = await memberClient(() => undefined);
  try {
    await schemaRefused(client, "get_record", { run_id: "5" });
    await schemaRefused(client, "get_record", { run_id: 1.5 });
    assert.equal(api.requests.length, 0);
  } finally {
    await api.close();
  }
});

test("E-mcp-get-05: a server answer that is not a JSON object is a plain tool error", async () => {
  for (const body of ["[1,2]", "\"text\"", "not json", "null"]) {
    const { api, client } = await memberClient((e) => (e.path === "/runs/5/artifacts" ? { status: 200, body } : undefined));
    try {
      const error = await refused(client, "get_record", { run_id: 5 });
      assert.match(error, /^The Verdifax API('s bundle is not JSON| did not answer with a bundle)$/, body);
    } finally {
      await api.close();
    }
  }
});

// ---------------------------------------------------------------- list_records

test("E-mcp-list-03: with no limit the default 20 is sent", async () => {
  const { api, client } = await memberClient((e) => (e.path === "/runs" ? { status: 200, body: { ok: true, runs: [], total: 0 } } : undefined));
  try {
    const out = await accepted(client, "list_records", {});
    assert.equal(out.limit, 20);
    assert.equal(out.offset, 0);
    assert.equal(api.requests.find((r) => r.path === "/runs").query.get("limit"), "20");
  } finally {
    await api.close();
  }
});

test("E-mcp-list-04: limit 0 or 101 and offset -1 are refused by the schema", async () => {
  const { api, client } = await memberClient(() => undefined);
  try {
    for (const args of [{ limit: 0 }, { limit: 101 }, { offset: -1 }]) await schemaRefused(client, "list_records", args);
    assert.equal(api.requests.length, 0);
  } finally {
    await api.close();
  }
});

test("E-mcp-list-05: an offset past the end gives an empty list with the true total", async () => {
  const { api, client } = await memberClient((e) => (e.path === "/runs" ? { status: 200, body: { ok: true, runs: [], total: 7 } } : undefined));
  try {
    const out = await accepted(client, "list_records", { offset: 500 });
    assert.deepEqual([out.runs, out.total, out.offset], [[], 7, 500]);
    assert.equal(api.requests.find((r) => r.path === "/runs").query.get("offset"), "500");
  } finally {
    await api.close();
  }
});

test("E-mcp-list-06: an account with no records gives an empty list and total 0", async () => {
  const { api, client } = await memberClient((e) => (e.path === "/runs" ? { status: 200, body: { ok: true, runs: [], total: 0 } } : undefined));
  try {
    const out = await accepted(client, "list_records", {});
    assert.deepEqual([out.runs, out.total], [[], 0]);
  } finally {
    await api.close();
  }
});

// ---------------------------------------------------------------- read_feed

const HEAD = { format: "verdifax.feed-head.v1", account: "account-7", sequence: 9, head_hash: "a".repeat(64), head_statement_hash: "b".repeat(64), stated_at: "2026-11-17T12:00:00Z" };

test("E-mcp-feed-04: after equal to the last sequence gives empty events with the head present", async () => {
  const { api, client } = await memberClient((e) => (e.path === "/signals" ? { status: 200, body: { events: [], next_after: 9, newest: 9, head: HEAD } } : undefined));
  try {
    const out = await accepted(client, "read_feed", { after: 9 });
    assert.deepEqual(out.events, []);
    assert.deepEqual(out.head, HEAD);
    assert.equal(api.requests.find((r) => r.path === "/signals").query.get("after"), "9");
  } finally {
    await api.close();
  }
});

test("E-mcp-feed-05: limit 500 is accepted; 501 and 0 are refused by the schema", async () => {
  const { api, client } = await memberClient((e) => (e.path === "/signals" ? { status: 200, body: { events: [], next_after: 0, newest: 0 } } : undefined));
  try {
    await accepted(client, "read_feed", { limit: 500 });
    assert.equal(api.requests.find((r) => r.path === "/signals").query.get("limit"), "500");
    await schemaRefused(client, "read_feed", { limit: 501 });
    await schemaRefused(client, "read_feed", { limit: 0 });
  } finally {
    await api.close();
  }
});

test("E-mcp-feed-06: a server error on the feed is a plain tool error", async () => {
  const { api, client } = await memberClient((e) => (e.path === "/signals" ? { status: 403, body: { ok: false, error: "feed key revoked" } } : undefined));
  try {
    assert.match(await refused(client, "read_feed", {}), /^The Verdifax API answered HTTP 403: .*feed key revoked/);
  } finally {
    await api.close();
  }
});

// ---------------------------------------------------------------- list_pending_signoffs

const ev = (i) => ({ specversion: "1.0", id: String(i), data: { kind: "run.sealed", sequence: i, entry: { run_id: i, signoff_required: false } } });

test("E-mcp-pend-04: an empty feed gives an empty list", async () => {
  const { api, client } = await memberClient((e) => (e.path === "/signals" ? { status: 200, body: { events: [], next_after: 0, newest: 0 } } : undefined));
  try {
    const out = await accepted(client, "list_pending_signoffs", {});
    assert.deepEqual([out.run_ids, out.events_read, out.pages_read], [[], 0, 1]);
  } finally {
    await api.close();
  }
});

test("E-mcp-pend-05: exactly 500 events, then an empty page, are all read once with no error", async () => {
  const page = Array.from({ length: 500 }, (_, i) => ev(i + 1));
  const { api, client } = await memberClient((e) => {
    if (e.path !== "/signals") return undefined;
    const after = Number(e.query.get("after"));
    return after === 0 ? { status: 200, body: { events: page, next_after: 500, newest: 500 } } : { status: 200, body: { events: [], next_after: 500, newest: 500 } };
  });
  try {
    const out = await accepted(client, "list_pending_signoffs", {});
    assert.deepEqual([out.events_read, out.pages_read, out.run_ids], [500, 2, []]);
    assert.deepEqual(api.requests.filter((r) => r.path === "/signals").map((r) => r.query.get("after")), ["0", "500"]);
  } finally {
    await api.close();
  }
});

test("E-mcp-pend-06: more than 200 full pages (100,000 events) is refused at the page limit", { timeout: 120000 }, async () => {
  const pageText = (after) => JSON.stringify({ events: Array.from({ length: 500 }, (_, i) => ev(after + i + 1)), next_after: after + 500, newest: 1e9 });
  const { api, client } = await memberClient((e) => (e.path === "/signals" ? { status: 200, body: pageText(Number(e.query.get("after"))) } : undefined));
  try {
    assert.match(await refused(client, "list_pending_signoffs", {}), /The feed holds more than 100000 events; this tool does not answer from part of a feed/);
    assert.equal(api.requests.filter((r) => r.path === "/signals").length, 200);
  } finally {
    await api.close();
  }
});

test("E-mcp-pend-07: a full page with no next place is refused", async () => {
  const page = Array.from({ length: 500 }, (_, i) => ev(i + 1));
  for (const nextAfter of [undefined, 0, "500"]) {
    const { api, client } = await memberClient((e) => (e.path === "/signals" ? { status: 200, body: { events: page, newest: 900, ...(nextAfter === undefined ? {} : { next_after: nextAfter }) } } : undefined));
    try {
      assert.equal(await refused(client, "list_pending_signoffs", {}), "The Verdifax API's feed page names no next place");
    } finally {
      await api.close();
    }
  }
});

test("E-mcp-pend-10: with no feed key the tool gives a plain refusal", async () => {
  const api = await fakeAPI((e) => keyCheck(e));
  try {
    const { client } = await connect({ config: config({ baseURL: api.baseURL, apiKey: MEMBER_KEY }), grants: { grantedTools: null } });
    assert.equal(await refused(client, "list_pending_signoffs", {}), "VERDIFAX_FEED_KEY is not set, so this tool cannot read the signal feed");
    assert.equal(api.requests.length, 0);
  } finally {
    await api.close();
  }
});

// ---------------------------------------------------------------- get_signoffs

test("E-mcp-sig-03: a run with several sign-offs, approve and reject, gives them all in order", async () => {
  const list = [
    { decision: "approve", signoff_hash: "1".repeat(64), signed_at: "2026-11-01T00:00:00Z" },
    { decision: "reject", signoff_hash: "2".repeat(64), signed_at: "2026-11-02T00:00:00Z" },
    { decision: "approve", signoff_hash: "3".repeat(64), signed_at: "2026-11-03T00:00:00Z" },
  ];
  const { api, client } = await memberClient((e) => (e.path === "/runs/5/signoffs" ? { status: 200, body: list } : undefined));
  try {
    assert.deepEqual((await accepted(client, "get_signoffs", { run_id: 5 })).signoffs, list);
  } finally {
    await api.close();
  }
});

test("E-mcp-sig-04: a run not found is a plain tool error", async () => {
  const { api, client } = await memberClient((e) => (e.path === "/runs/77/signoffs" ? { status: 404, body: { ok: false, error: "run not found" } } : undefined));
  try {
    assert.match(await refused(client, "get_signoffs", { run_id: 77 }), /^The Verdifax API answered HTTP 404: .*run not found/);
  } finally {
    await api.close();
  }
});

// ---------------------------------------------------------------- test_policy

const policyAnswer = { status: 200, body: { ok: true, sealed: false, outcome: "allow", fired_rule_id: "r", reason_code: "OK" } };

test("E-mcp-pol-07: a policy file of exactly 1 MiB is accepted; one byte more is refused", async () => {
  const dir = wd();
  const exact = '{"p":"' + "x".repeat(1048576 - 8) + '"}';
  assert.equal(Buffer.byteLength(exact), 1048576);
  writeFileSync(join(dir, "exact.json"), exact);
  writeFileSync(join(dir, "over.json"), exact + " ");
  const { api, client } = await memberClient((e) => (e.path === "/policies/test" ? policyAnswer : undefined), { workdir: dir });
  try {
    await accepted(client, "test_policy", { inputs: {}, document_path: "exact.json" });
    assert.equal(JSON.parse(api.requests.find((r) => r.path === "/policies/test").body).document, exact);
    assert.equal(await refused(client, "test_policy", { inputs: {}, document_path: "over.json" }), "document_path is larger than 1 MB");
    assert.equal(api.requests.filter((r) => r.path === "/policies/test").length, 1);
  } finally {
    await api.close();
  }
});

test("E-mcp-pol-09: test_policy without inputs is refused by the schema", async () => {
  const { api, client } = await memberClient(() => undefined);
  try {
    await schemaRefused(client, "test_policy", { document_hash: "f".repeat(64) });
    assert.equal(api.requests.length, 0);
  } finally {
    await api.close();
  }
});

test("E-mcp-pol-10: document_hash in uppercase is refused by the schema", async () => {
  const { api, client } = await memberClient(() => undefined);
  try {
    await schemaRefused(client, "test_policy", { inputs: {}, document_hash: "F".repeat(64) });
  } finally {
    await api.close();
  }
});

test("E-mcp-pol-11: a document_hash unknown to the server is a plain tool error", async () => {
  const { api, client } = await memberClient((e) => (e.path === "/policies/test" ? { status: 404, body: { ok: false, error: "policy document not found" } } : undefined));
  try {
    assert.match(await refused(client, "test_policy", { inputs: {}, document_hash: "e".repeat(64) }), /^The Verdifax API answered HTTP 404: .*policy document not found/);
  } finally {
    await api.close();
  }
});

// ---------------------------------------------------------------- seal_decision

test("E-mcp-seal-05: a client that gives a name but no version sends only client_name", async () => {
  const api = await fakeAPI((e) => (e.path === "/execute" ? okSeal() : keyCheck(e)));
  try {
    const { client } = await connect({ config: config({ baseURL: api.baseURL, apiKey: MEMBER_KEY }), grants: { grantedTools: null } }, { name: "Named Client", version: "" });
    const out = await accepted(client, "seal_decision", SEAL_ARGS);
    const sent = JSON.parse(api.requests.find((r) => r.path === "/execute").body);
    assert.deepEqual(sent.attested_context, { attested: true, client_name: "Named Client" });
    assert.deepEqual(out.declared_client, { name: "Named Client", version: "", label: "declared, not verified" });
  } finally {
    await api.close();
  }
});

test("E-mcp-seal-06: client_name put in attested_context by the caller is refused by the schema", async () => {
  const { api, client } = await sealServer(okSeal);
  try {
    for (const field of ["client_name", "client_version", "attested"]) {
      await schemaRefused(client, "seal_decision", { ...SEAL_ARGS, attested_context: { [field]: field === "attested" ? true : "Fake" } });
    }
    assert.equal(api.requests.length, 0);
  } finally {
    await api.close();
  }
});

test("E-mcp-seal-11: a server 503, or no answer within the time limit, is a tool error (limit shortened to 1 s)", async () => {
  const { api, client } = await sealServer(() => ({ status: 503, body: { ok: false, error: "busy" } }));
  try {
    assert.equal(await refused(client, "seal_decision", SEAL_ARGS), "The Verdifax API answered HTTP 503: busy");
  } finally {
    await api.close();
  }
  const saved = contract.implementation.limits.request_timeout_seconds;
  contract.implementation.limits.request_timeout_seconds = 1;
  const slow = await sealServer(() => new Promise((r) => setTimeout(() => r(okSeal()), 2500)));
  try {
    assert.match(await refused(slow.client, "seal_decision", SEAL_ARGS), /could not be reached/);
  } finally {
    contract.implementation.limits.request_timeout_seconds = saved;
    await slow.api.close();
  }
  assert.equal(saved, 60);
});

test("E-mcp-seal-15: a hidden character inside attested_context or data_use is refused naming the field; nothing is sent", async () => {
  const { api, client } = await sealServer(okSeal);
  try {
    const a = await refused(client, "seal_decision", { ...SEAL_ARGS, attested_context: { decision_note: "ok\u200b" } });
    assert.match(a, /^arguments\.attested_context\.decision_note holds a control or zero-width character/);
    const b = await refused(client, "seal_decision", { ...SEAL_ARGS, attested_context: { actor_id: "x" }, policy_context: { object_id: "o\u202e" } });
    assert.match(b, /^arguments\.policy_context\.object_id holds a control or zero-width character/);
    assert.equal(api.requests.length, 0);
  } finally {
    await api.close();
  }
});

test("E-mcp-seal-16: U+2028 in payload_text is refused and nothing is sent", async () => {
  const { api, client } = await sealServer(okSeal);
  try {
    for (const ch of ["\u2028", "\u2029"]) {
      assert.match(await refused(client, "seal_decision", { ...SEAL_ARGS, payload_text: `line${ch}two` }), /^arguments\.payload_text holds a control or zero-width character/);
    }
    assert.equal(api.requests.length, 0);
  } finally {
    await api.close();
  }
});

test("E-mcp-seal-18: payload_text of 100000 characters is accepted; 100001 is refused by the schema", async () => {
  const { api, client } = await sealServer(okSeal);
  try {
    await accepted(client, "seal_decision", { ...SEAL_ARGS, payload_text: "p".repeat(100000) });
    await schemaRefused(client, "seal_decision", { ...SEAL_ARGS, payload_text: "p".repeat(100001) });
    assert.equal(api.requests.filter((r) => r.path === "/execute").length, 1);
  } finally {
    await api.close();
  }
});

test("E-mcp-seal-19: route_id with non-ASCII or of 257 characters is refused; 256 is accepted", async () => {
  const { api, client } = await sealServer(okSeal);
  try {
    await accepted(client, "seal_decision", { ...SEAL_ARGS, route_id: "r".repeat(256) });
    await schemaRefused(client, "seal_decision", { ...SEAL_ARGS, route_id: "r".repeat(257) });
    await schemaRefused(client, "seal_decision", { ...SEAL_ARGS, route_id: "café" });
  } finally {
    await api.close();
  }
});

test("E-mcp-seal-20: program_id or registry_record_hash not 64 lowercase hex is refused by the schema", async () => {
  const { api, client } = await sealServer(okSeal);
  try {
    for (const field of ["program_id", "registry_record_hash"]) {
      for (const bad of ["A".repeat(64), "a".repeat(63), "a".repeat(65), "g".repeat(64)]) await schemaRefused(client, "seal_decision", { ...SEAL_ARGS, [field]: bad });
    }
    assert.equal(api.requests.length, 0);
  } finally {
    await api.close();
  }
});

test("E-mcp-seal-21: attested_context {} is refused (minProperties 1)", async () => {
  const { api, client } = await sealServer(okSeal);
  try {
    await schemaRefused(client, "seal_decision", { ...SEAL_ARGS, attested_context: {} });
  } finally {
    await api.close();
  }
});

test("E-mcp-seal-22: model_temperature 0 and 100 are accepted; 101 is refused", async () => {
  const { api, client } = await sealServer(okSeal);
  try {
    for (const t of [0, 100]) await accepted(client, "seal_decision", { ...SEAL_ARGS, attested_context: { model_temperature: t } });
    await schemaRefused(client, "seal_decision", { ...SEAL_ARGS, attested_context: { model_temperature: 101 } });
  } finally {
    await api.close();
  }
});

test("E-mcp-seal-23: policy_context classification TS_SCI is accepted; lowercase is refused", async () => {
  const { api, client } = await sealServer(okSeal);
  try {
    await accepted(client, "seal_decision", { ...SEAL_ARGS, policy_context: { classification: "TS_SCI" } });
    await schemaRefused(client, "seal_decision", { ...SEAL_ARGS, policy_context: { classification: "public" } });
  } finally {
    await api.close();
  }
});

test("E-mcp-seal-25: data_use code uppercase or 65 characters, 21 categories, a repeated category or a bad reference is refused by the schema", async () => {
  const { api, client } = await sealServer(okSeal);
  try {
    const bad = [
      { purpose: "Claims" },
      { purpose: "p".repeat(65) },
      { basis: "Contract" },
      { categories: Array.from({ length: 21 }, (_, i) => `c${i}`) },
      { categories: ["health", "health"] },
      { reference: "hmac-sha256:" + "A".repeat(64) },
      { reference: "sha256:" + "a".repeat(64) },
    ];
    for (const dataUse of bad) await schemaRefused(client, "seal_decision", { ...SEAL_ARGS, policy_context: { data_use: dataUse } });
    await accepted(client, "seal_decision", { ...SEAL_ARGS, policy_context: { data_use: { purpose: "p".repeat(64), categories: Array.from({ length: 20 }, (_, i) => `c${i}`), reference: "hmac-sha256:" + "a".repeat(64) } } });
  } finally {
    await api.close();
  }
});

test("E-mcp-seal-26: data_quality with 51 checks is refused by the schema", async () => {
  const { api, client } = await sealServer(okSeal);
  try {
    const check = { name: "n", result: "pass" };
    await schemaRefused(client, "seal_decision", { ...SEAL_ARGS, policy_context: { data_quality: { checks: Array(51).fill(check) } } });
    await accepted(client, "seal_decision", { ...SEAL_ARGS, policy_context: { data_quality: { checks: Array(50).fill(check) } } });
  } finally {
    await api.close();
  }
});

// The signed text is the exact body; the record's request signature verifies
// the way the verifier checks it: version 2 preimage with the payload hash the
// record seals (payload_text_hash, sha256 of the exact text).
async function signedSeal(payload) {
  const seed = Buffer.from("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "hex");
  const publicKey = createPublicKey(createPrivateKey({ key: Buffer.concat([PKCS8, seed]), format: "der", type: "pkcs8" }));
  const api = await fakeAPI((e) => (e.path === "/execute" ? okSeal() : keyCheck(e)));
  try {
    const args = { ...SEAL_ARGS, payload_text: payload };
    const { client } = await connect({ config: config({ baseURL: api.baseURL, apiKey: MEMBER_KEY, requestKey: seed }), grants: { grantedTools: null } });
    const out = await accepted(client, "seal_decision", args);
    assert.deepEqual([out.sealed, out.signed], [true, true]);
    const wire = api.requests.find((r) => r.path === "/execute").body;
    const sent = JSON.parse(wire);
    const preimage = requestSignaturePreimageV2({
      body_hash: sha256Hex(sent.signed_request), payload_hash: sha256Hex(payload), program_id: args.program_id, route_id: args.route_id,
      registry_record_hash: args.registry_record_hash, ai_output_hash: "", signed_at: sent.request_signature.signed_at, nonce: sent.request_signature.nonce,
    });
    assert.ok(verifySignature(null, preimage, publicKey, Buffer.from(sent.request_signature.signature, "base64")));
    return { wire, sent };
  } finally {
    await api.close();
  }
}

test("E-mcp-seal-29: payload_text holding <, > or & is sealed and its signature verifies (the characters are written as is)", async () => {
  const payload = "Approve <claim> 7 & pay > 300";
  const { wire, sent } = await signedSeal(payload);
  assert.equal(JSON.parse(sent.signed_request).payload_text, payload);
  assert.ok(sent.signed_request.includes(payload));
  assert.ok(!/\\u003c|\\u003e|\\u0026/i.test(wire));
});

test("E-mcp-seal-31: a canonical JSON payload_text is sealed and verifies; its exact-text hash is the canonical hash", async () => {
  const payload = '{"a":2,"b":1}';
  const { sent } = await signedSeal(payload);
  assert.equal(JSON.parse(sent.signed_request).payload_text, payload);
  assert.equal(JSON.stringify(JSON.parse(payload)), payload); // canonical: the server's hash of it is the same text's hash
});

test("E-mcp-seal-32: a server 200 answer with a halted outcome is returned as given", async () => {
  const answer = { ok: true, run_id: 12, record_hash: "7".repeat(64), outcome: "halted", halted_stage: "aivp" };
  const { api, client } = await sealServer(() => ({ status: 200, body: answer }));
  try {
    const out = await accepted(client, "seal_decision", SEAL_ARGS);
    assert.deepEqual(out.answer, answer);
    assert.equal(out.answer.outcome, "halted");
    assert.deepEqual([out.run_id, out.record_hash, out.http_status], [12, "7".repeat(64), 200]);
  } finally {
    await api.close();
  }
});

test("E-mcp-seal-33: a seal answer larger than 4 MiB is refused", async () => {
  const big = JSON.stringify({ ok: true, run_id: 1, record_hash: "9".repeat(64), pad: "x".repeat(contract.implementation.limits.max_answer_bytes + 10) });
  const { api, client } = await sealServer(() => ({ status: 200, body: big }));
  try {
    assert.equal(await refused(client, "seal_decision", SEAL_ARGS), "The Verdifax API's answer is larger than this server accepts");
  } finally {
    await api.close();
  }
});

// ---------------------------------------------------------------- prepare_signoff

test("E-mcp-prep-09: decision reject gives a command that says reject", async () => {
  const { client } = await connect({ config: config(), grants: { grantedTools: null } });
  const out = await accepted(client, "prepare_signoff", { kind: "receipt", run_id: 4, digest: "d".repeat(64), decision: "reject" });
  assert.equal(out.decision, "reject");
  assert.ok(out.command.includes(`, "reject", key)`), out.command);
  assert.ok(!out.command.includes("approve"));
});

test("E-mcp-prep-10: job_id of 128 characters is accepted; 129 and an uppercase digest are refused", async () => {
  const { client } = await connect({ config: config(), grants: { grantedTools: null } });
  const base = { kind: "job", run_id: 4, digest: "d".repeat(64), decision: "approve" };
  const ok = await accepted(client, "prepare_signoff", { ...base, job_id: "j".repeat(128) });
  assert.equal(ok.target.job_id, "j".repeat(128));
  await schemaRefused(client, "prepare_signoff", { ...base, job_id: "j".repeat(129) });
  await schemaRefused(client, "prepare_signoff", { ...base, job_id: "j", digest: "D".repeat(64) });
});

test("E-mcp-prep-11: with no API key and not in the grants list, prepare_signoff still prints the command", async () => {
  const { client } = await connect({ config: config(), grants: { grantedTools: [] } });
  const out = await accepted(client, "prepare_signoff", { kind: "record", run_id: 1, digest: "1".repeat(64), decision: "approve" });
  assert.match(out.command, /^python3 -c /);
  const withNone = await connect({ config: config(), grants: { grantedTools: ["get_record"] } });
  await accepted(withNone.client, "prepare_signoff", { kind: "record", run_id: 1, digest: "1".repeat(64), decision: "approve" });
});

// ---------------------------------------------------------------- parity gaps (TypeScript half)

test("E-mcp-par-02: an argument refused by the schema: the TypeScript text names the field and does not echo the value", async () => {
  const { api, client } = await sealServer(okSeal);
  try {
    const error = await schemaRefused(client, "seal_decision", { ...SEAL_ARGS, program_id: "ZZ<&>QQ" });
    assert.equal(error, 'Refused: /program_id must match pattern "^[0-9a-f]{64}$"');
    assert.ok(!error.includes("ZZ"));
  } finally {
    await api.close();
  }
});

test("E-mcp-par-03: base URL http://LOCALHOST is accepted by TypeScript", () => {
  assert.equal(loadConfig({ VERDIFAX_BASE_URL: "http://LOCALHOST:9090" }).baseURL, "http://localhost:9090");
});

test("E-mcp-par-05: a base URL such as https://api.example.com:443/ is rewritten in normal form by TypeScript", () => {
  assert.equal(loadConfig({ VERDIFAX_BASE_URL: "https://API.example.com:443/" }).baseURL, "https://api.example.com");
});

test("E-mcp-par-06: a redirect from /stats: TypeScript says 'could not be checked'", async () => {
  const api = await fakeAPI(() => ({ status: 307, body: "", headers: { Location: "https://elsewhere.example/stats" } }));
  try {
    await assert.rejects(prepare({ VERDIFAX_BASE_URL: api.baseURL, VERDIFAX_API_KEY: MEMBER_KEY }), (err) => {
      assert.match(err.message, /^VERDIFAX_API_KEY could not be checked: /);
      assert.doesNotMatch(err.message, /HTTP 3/);
      return true;
    });
  } finally {
    await api.close();
  }
});

test("E-mcp-par-07: the HTTP token length is counted in UTF-16 units by TypeScript", () => {
  // 16 characters outside the BMP are 32 UTF-16 units: accepted here.
  assert.equal(loadConfig({ VERDIFAX_MCP_HTTP_TOKEN: "😀".repeat(16) }).httpToken, "😀".repeat(16));
  // 31 BMP characters are 31 units: refused.
  assert.throws(() => loadConfig({ VERDIFAX_MCP_HTTP_TOKEN: "é".repeat(31) }), /at least 32 characters/);
});

test("E-mcp-par-09: a host beyond this machine without a token: TypeScript refuses before printing 'listening'", () => {
  const run = runMain(["--http", "--host", "0.0.0.0", "--port", "8765"]);
  assert.equal(run.status, 1);
  assert.match(run.stderr, /verdifax-mcp: HTTP mode beyond this machine needs VERDIFAX_MCP_HTTP_TOKEN/);
  assert.doesNotMatch(run.stderr, /listening/);
});

test("E-mcp-par-10: a wrong HTTP path with a token set and no token sent gets 404 in TypeScript", async () => {
  const http = await startHttp({ host: "127.0.0.1", port: 0, token: "t".repeat(40), newServer });
  const { port } = http.address();
  try {
    assert.equal((await rawPost(port, "/wrong", { body: INITIALIZE })).status, 404);
  } finally {
    await new Promise((r) => http.close(r));
  }
});

test("E-mcp-par-11: an unknown session gets 404 'unknown session' in TypeScript", async () => {
  const http = await startHttp({ host: "127.0.0.1", port: 0, newServer });
  const { port } = http.address();
  try {
    const res = await rawPost(port, "/mcp", { headers: { "Mcp-Session-Id": "00000000-0000-0000-0000-000000000000" }, body: INITIALIZE });
    assert.equal(res.status, 404);
    assert.deepEqual(JSON.parse(res.text), { error: "unknown session" });
  } finally {
    await new Promise((r) => http.close(r));
  }
});

test("E-mcp-par-12: a lone surrogate in seal_decision payload_text is refused by TypeScript and nothing is sent", async () => {
  const { api, client } = await sealServer(okSeal);
  try {
    assert.match(await refused(client, "seal_decision", { ...SEAL_ARGS, payload_text: "ok \ud800 there" }), /^arguments\.payload_text holds a control or zero-width character/);
    assert.equal(api.requests.length, 0);
  } finally {
    await api.close();
  }
});

test("E-mcp-par-14: get_record answer not an object: TypeScript says 'is not JSON' or 'did not answer with a bundle'", async () => {
  for (const [body, want] of [["[]", "The Verdifax API did not answer with a bundle"], ["{oops", "The Verdifax API's bundle is not JSON"]]) {
    const { api, client } = await memberClient((e) => (e.path === "/runs/5/artifacts" ? { status: 200, body } : undefined));
    try {
      assert.equal(await refused(client, "get_record", { run_id: 5 }), want);
    } finally {
      await api.close();
    }
  }
});

test("E-mcp-par-16: a feed page with head {} stops the paging in TypeScript", async () => {
  const page = Array.from({ length: 500 }, (_, i) => ev(i + 1));
  const { api, client } = await memberClient((e) => (e.path === "/signals" ? { status: 200, body: { events: page, next_after: 500, newest: 900, head: {} } } : undefined));
  try {
    const res = await callRaw(client, "list_pending_signoffs", {});
    assert.equal(api.requests.filter((r) => r.path === "/signals").length, 1, JSON.stringify(res).slice(0, 300));
  } finally {
    await api.close();
  }
});

test("E-mcp-par-17: a verifier killed by a signal gives exit_code -1 in TypeScript", async () => {
  const path = script(`if [ "$1" = --version ]; then echo v; exit 0; fi\nkill -TERM $$`);
  const { client } = await connect({ config: config({ workdir: wd(), verifierPath: path }), grants: { grantedTools: null } });
  assert.equal((await accepted(client, "verify_record", { path: "records/bundle.json" })).exit_code, -1);
});

test("E-mcp-par-19: a verifier executable only for another user is refused by TypeScript (access X_OK)", async () => {
  const path = script(`echo v`);
  chmodSync(path, 0o611);
  const { client } = await connect({ config: config({ workdir: wd(), verifierPath: path }), grants: { grantedTools: null } });
  assert.equal(await refused(client, "verify_record", { path: "records/bundle.json" }), "VERDIFAX_VERIFY_PATH does not name a program this server can run");
});

test("E-mcp-par-20: hidden characters in two fields: TypeScript names the first in the given order", async () => {
  const { api, client } = await sealServer(okSeal);
  try {
    const error = await refused(client, "seal_decision", { ...SEAL_ARGS, attested_context: { decision_note: "n\u200b", actor_id: "a\u200b" } });
    assert.match(error, /^arguments\.attested_context\.decision_note holds/);
  } finally {
    await api.close();
  }
});

test("E-mcp-par-21: an unknown tool name, or arguments that are not an object, get a protocol error in TypeScript", async () => {
  const { client } = await connect({ config: config(), grants: { grantedTools: null } });
  await assert.rejects(client.callTool({ name: "no_such_tool", arguments: {} }), (err) => /Unknown tool: no_such_tool/.test(err.message) && err.code === -32602);
  for (const args of [[1, 2], "text", 5]) {
    await assert.rejects(client.request({ method: "tools/call", params: { name: "get_record", arguments: args } }, CallToolResultSchema), (err) => err.code === -32602 || err.code === -32603, JSON.stringify(args));
  }
});

test("E-mcp-par-22: a seal_decision number given as 1.0 is sent as 1 by TypeScript", async () => {
  const { api, client } = await sealServer(okSeal);
  try {
    await accepted(client, "seal_decision", { ...SEAL_ARGS, attested_context: { actor_id: "a" }, policy_context: { session_age_seconds: 1.0, mfa_satisfied: true } });
    assert.ok(api.requests.find((r) => r.path === "/execute").body.includes('"session_age_seconds":1}'));
  } finally {
    await api.close();
  }
});

test("E-mcp-par-23: a pattern field ending in a line feed is refused by TypeScript", async () => {
  const { api, client } = await sealServer(okSeal);
  try {
    await schemaRefused(client, "seal_decision", { ...SEAL_ARGS, route_id: "abc\n" });
    await schemaRefused(client, "seal_decision", { ...SEAL_ARGS, program_id: "a".repeat(64) + "\n" });
    const { client: c2 } = await connect({ config: config(), grants: { grantedTools: null } });
    await schemaRefused(c2, "prepare_signoff", { kind: "job", run_id: 1, digest: "c".repeat(64) + "\n", job_id: "abc", decision: "approve" });
    await schemaRefused(c2, "prepare_signoff", { kind: "job", run_id: 1, digest: "c".repeat(64), job_id: "abc\n", decision: "approve" });
    await accepted(c2, "prepare_signoff", { kind: "job", run_id: 1, digest: "c".repeat(64), job_id: "abc", decision: "approve" });
  } finally {
    await api.close();
  }
});
