// Case list E, group e_mcp, TypeScript server: the case that was open,
// E-mcp-par-15, now gives the case list's right answer and runs with the
// suite.

import assert from "node:assert/strict";
import { test } from "node:test";

import { connect, config, fakeAPI, keyCheck, MEMBER_KEY } from "./helpers.mjs";

test("E-mcp-par-15: a list_records answer without total gives total null in TypeScript", async () => {
  const api = await fakeAPI((e) => (e.path === "/runs" ? { status: 200, body: { ok: true, runs: [{ id: 1 }] } } : keyCheck(e)));
  try {
    const { client } = await connect({ config: config({ baseURL: api.baseURL, apiKey: MEMBER_KEY }), grants: { grantedTools: null } });
    const res = await client.callTool({ name: "list_records", arguments: {} });
    assert.equal(res.structuredContent.total, null);
  } finally {
    await api.close();
  }
});
