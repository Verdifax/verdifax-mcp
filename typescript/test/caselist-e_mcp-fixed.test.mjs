// Case list E, group e_mcp, TypeScript server: findings of the test phase that
// are now fixed, or whose case-list row was corrected to the documented
// answer. They run by default.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { chmodSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer as createNetServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { after, test } from "node:test";

import { contract } from "../dist/contract.js";
import { parseArgs } from "../dist/startup.js";
import { connect, config, fakeAPI, keyCheck, parseResult, workdir, MEMBER_KEY } from "./helpers.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const MAIN = join(here, "..", "dist", "main.js");
const SEAL_ARGS = { program_id: "a".repeat(64), route_id: "claims/review", registry_record_hash: "b".repeat(64), payload_text: "Approve claim 7." };

const temps = [];
after(() => {
  for (const dir of temps) rmSync(dir, { recursive: true, force: true });
});

function cleanEnv() {
  const out = {};
  for (const [k, v] of Object.entries(process.env)) if (!k.startsWith("VERDIFAX_")) out[k] = v;
  return out;
}

async function freePort(host) {
  const srv = createNetServer();
  await new Promise((r) => srv.listen(0, host, r));
  const { port } = srv.address();
  await new Promise((r) => srv.close(r));
  return port;
}

test("E-mcp-get-07: an unreachable API, like a 500, is a tool error that starts 'The Verdifax API'", async () => {
  const api = await fakeAPI((e) => (e.path === "/runs/5/artifacts" ? { status: 500, body: { ok: false, error: "boom" } } : keyCheck(e)));
  try {
    const { client } = await connect({ config: config({ baseURL: api.baseURL, apiKey: MEMBER_KEY }), grants: { grantedTools: null } });
    const res = await client.callTool({ name: "get_record", arguments: { run_id: 5 } });
    assert.equal(res.isError, true);
    assert.equal(parseResult(res).error, "The Verdifax API answered HTTP 500: boom");
  } finally {
    await api.close();
  }
  const port = await freePort("127.0.0.1");
  const baseURL = `http://127.0.0.1:${port}`;
  const { client } = await connect({ config: config({ baseURL, apiKey: MEMBER_KEY }), grants: { grantedTools: null } });
  const res = await client.callTool({ name: "get_record", arguments: { run_id: 5 } });
  assert.equal(res.isError, true);
  assert.equal(parseResult(res).error, `The Verdifax API at ${baseURL} could not be reached`);
});

test("E-mcp-get-08: a get_record answer larger than 4 MiB is refused", async () => {
  const big = JSON.stringify({ pad: "x".repeat(contract.implementation.limits.max_answer_bytes + 10) });
  const api = await fakeAPI((e) => (e.path === "/runs/5/artifacts" ? { status: 200, body: big } : keyCheck(e)));
  try {
    const { client } = await connect({ config: config({ baseURL: api.baseURL, apiKey: MEMBER_KEY }), grants: { grantedTools: null } });
    const res = await client.callTool({ name: "get_record", arguments: { run_id: 5 } });
    assert.equal(res.isError, true, "a 4 MiB+ answer was accepted");
    assert.equal(parseResult(res).error, "The Verdifax API's answer is larger than this server accepts");
  } finally {
    await api.close();
  }
});

async function seal(answer) {
  const api = await fakeAPI((e) => (e.path === "/execute" ? answer : keyCheck(e)));
  try {
    const { client } = await connect({ config: config({ baseURL: api.baseURL, apiKey: MEMBER_KEY }), grants: { grantedTools: null } });
    return await client.callTool({ name: "seal_decision", arguments: SEAL_ARGS });
  } finally {
    await api.close();
  }
}

test("E-mcp-seal-09 (case-list correction): a 422 answer with no record_hash is an unsealed, not_completed answer", async () => {
  const body = { ok: false, error: "policy refused", run_id: 43 };
  const res = await seal({ status: 422, body });
  assert.notEqual(res.isError, true, JSON.stringify(res.content));
  const out = res.structuredContent;
  assert.deepEqual([out.sealed, out.outcome, out.record_hash, out.run_id, out.answer], [false, "not_completed", null, 43, body]);
});

test("E-mcp-seal-12: a server answer that is not a JSON object, or names no run, is a tool error, and one without an outcome field is a run result", async () => {
  for (const body of ["[1]", "\"x\""]) {
    const res = await seal({ status: 200, body });
    assert.equal(res.isError, true, body);
  }
  for (const body of [{ ok: true, record_hash: "9".repeat(64), outcome: "completed" }, { ok: true, run_id: 0, record_hash: "9".repeat(64) }]) {
    const res = await seal({ status: 200, body });
    assert.equal(res.isError, true, `no run: ${JSON.stringify(res.structuredContent)}`);
    assert.equal(parseResult(res).error, "The Verdifax API did not answer with a run result");
  }
  const noOutcome = await seal({ status: 200, body: { ok: true, run_id: 1, record_hash: "9".repeat(64) } });
  assert.notEqual(noOutcome.isError, true, JSON.stringify(noOutcome.content));
  assert.deepEqual([noOutcome.structuredContent.sealed, noOutcome.structuredContent.outcome, noOutcome.structuredContent.run_id], [true, "completed", 1]);
});

test("E-mcp-seal-32: a server 200 answer with a halted outcome keeps it in the answer and is not_completed", async () => {
  const answer = { ok: true, run_id: 12, record_hash: "7".repeat(64), outcome: "halted" };
  const res = await seal({ status: 200, body: answer });
  assert.notEqual(res.isError, true, JSON.stringify(res.content));
  const out = res.structuredContent;
  assert.deepEqual([out.outcome, out.answer.outcome, out.sealed, out.run_id], ["not_completed", "halted", true, 12]);
});

test("E-mcp-http-09: --host ::1 prints a listening line with [::1]:PORT", { timeout: 30000 }, async () => {
  const port = await freePort("::1");
  const child = spawn(process.execPath, [MAIN, "--http", "--host", "::1", "--port", String(port)], { env: cleanEnv(), stdio: ["ignore", "ignore", "pipe"] });
  let stderr = "";
  try {
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`no listening line: ${stderr}`)), 20000);
      child.stderr.on("data", (c) => {
        stderr += c;
        if (stderr.includes("listening")) {
          clearTimeout(timer);
          resolve();
        }
      });
      child.on("exit", () => reject(new Error(`exited: ${stderr}`)));
    });
  } finally {
    child.kill("SIGKILL");
  }
  assert.ok(stderr.includes(`verdifax-mcp: listening on http://[::1]:${port}/mcp\n`), stderr.trim());
});

test("E-mcp-par-08 (case-list correction): TypeScript reads --port with Number(), so ' 80', '+80', '0x50' and '8e1' are port 80 and '8_0' is refused", () => {
  for (const p of [" 80", "+80", "0x50", "8e1"]) assert.equal(parseArgs(["--http", "--port", p]).port, 80, p);
  assert.throws(() => parseArgs(["--http", "--port", "8_0"]), /--port must be 1 to 65535/);
});

test("E-mcp-par-18 (case-list correction): when verdifax-verify --version fails, TypeScript reports version unknown, as Go and Python do", async () => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "verdifax-mcp-cl-fixed-")));
  temps.push(dir);
  const path = join(dir, "verdifax-verify");
  writeFileSync(path, `#!/bin/sh\nif [ "$1" = --version ]; then exit 3; fi\necho '{}'\n`);
  chmodSync(path, 0o755);
  const wdir = workdir();
  temps.push(wdir);
  const { client } = await connect({ config: config({ workdir: wdir, verifierPath: path }), grants: { grantedTools: null } });
  const res = await client.callTool({ name: "verify_record", arguments: { path: "records/bundle.json" } });
  assert.notEqual(res.isError, true, JSON.stringify(res.content));
  assert.deepEqual([res.structuredContent.verifier.version, res.structuredContent.outcome], ["unknown", "verified"]);
});

test("E-mcp-pol-08 and E-mcp-par-13: a policy file that is not UTF-8 is refused before sending, as Go refuses it", async () => {
  const dir = workdir();
  temps.push(dir);
  writeFileSync(join(dir, "latin1.json"), Buffer.from([0x7b, 0x22, 0x70, 0x22, 0x3a, 0x22, 0xff, 0xfe, 0x22, 0x7d]));
  writeFileSync(join(dir, "cut.json"), Buffer.from([0x7b, 0x7d, 0xc3]));
  writeFileSync(join(dir, "bom.json"), Buffer.from([0xef, 0xbb, 0xbf, 0x7b, 0x7d]));
  const api = await fakeAPI((e) => (e.path === "/policies/test" ? { status: 200, body: { ok: true, sealed: false, outcome: "allow", fired_rule_id: "r", reason_code: "OK" } } : keyCheck(e)));
  try {
    const { client } = await connect({ config: config({ baseURL: api.baseURL, apiKey: MEMBER_KEY, workdir: dir }), grants: { grantedTools: null } });
    for (const name of ["latin1.json", "cut.json"]) {
      const res = await client.callTool({ name: "test_policy", arguments: { inputs: {}, document_path: name } });
      assert.equal(res.isError, true, name);
      assert.equal(parseResult(res).error, "document_path is not valid UTF-8, so it could not be sent unchanged");
    }
    assert.equal(api.requests.filter((r) => r.path === "/policies/test").length, 0);
    const ok = await client.callTool({ name: "test_policy", arguments: { inputs: {}, document_path: "bom.json" } });
    assert.notEqual(ok.isError, true, JSON.stringify(ok.content));
    assert.equal(JSON.parse(api.requests.find((r) => r.path === "/policies/test").body).document, "﻿{}");
  } finally {
    await api.close();
  }
});
