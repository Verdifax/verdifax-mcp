"""Case list E, MCP connector rows, Python server (group e_mcp): findings of
the test phase that are now fixed, or whose case-list row was corrected to the
documented answer. They run by default. No production call."""

import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from conftest import FEED_KEY, MEMBER_KEY, connect, key_check, result_json
from verdifax_mcp.config import Config
from verdifax_mcp.contract import IMPL

PYTHON_DIR = Path(__file__).resolve().parents[1]
SEAL_ARGS = {"program_id": "a" * 64, "route_id": "claims/review", "registry_record_hash": "b" * 64, "payload_text": "Approve claim 7."}


def _free_port(family: int, host: str) -> int:
    with socket.socket(family) as s:
        s.bind((host, 0))
        return s.getsockname()[1]


def _sealed(i: int) -> dict:
    return {"specversion": "1.0", "id": str(i), "data": {"kind": "run.sealed", "sequence": i, "entry": {"run_id": i, "signoff_required": False}}}


def test_case_e_mcp_http_09_listening_line_brackets_an_ipv6_host() -> None:
    """E-mcp-http-09: with --host ::1 the listening line prints [::1]:PORT."""
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("VERDIFAX_")}
    env["PYTHONPATH"] = str(PYTHON_DIR)
    port = _free_port(socket.AF_INET6, "::1")
    proc = subprocess.Popen([sys.executable, "-m", "verdifax_mcp", "--http", "--host", "::1", "--port", str(port)], cwd=PYTHON_DIR, env=env, stderr=subprocess.PIPE, stdout=subprocess.DEVNULL, text=True)
    try:
        line = ""
        deadline = time.time() + 20
        while time.time() < deadline:
            line = proc.stderr.readline()
            if "listening" in line or not line:
                break
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        proc.stderr.close()
    assert line == f"verdifax-mcp: listening on http://[::1]:{port}/mcp\n", line


@pytest.mark.anyio
async def test_case_e_mcp_get_07_an_unreachable_api_is_a_the_verdifax_api_tool_error() -> None:
    """E-mcp-get-07 (unreachable half): the tool error reads "The Verdifax API ...", as seal_decision words it."""
    port = _free_port(socket.AF_INET, "127.0.0.1")
    base = f"http://127.0.0.1:{port}"
    async with connect(Config(base_url=base, api_key=MEMBER_KEY)) as client:
        down = await client.call_tool("get_record", {"run_id": 5})
    assert down.is_error
    assert result_json(down)["error"] == f"The Verdifax API at {base} could not be reached", result_json(down)


@pytest.mark.anyio
async def test_case_e_mcp_get_08_a_record_answer_over_4_mib_is_refused(fake_api) -> None:
    """E-mcp-get-08: an answer larger than 4 MiB is refused (limits.max_answer_bytes)."""
    big = {"pad": "x" * (IMPL["limits"]["max_answer_bytes"] + 10)}
    api = fake_api(lambda e: (200, big, {}) if e["path"] == "/runs/5/artifacts" else key_check(e))
    async with connect(Config(base_url=api.base_url, api_key=MEMBER_KEY)) as client:
        res = await client.call_tool("get_record", {"run_id": 5})
    assert res.is_error, "a 4 MiB + 10 byte bundle came back as a record"
    assert result_json(res)["error"] == "The Verdifax API's answer is larger than this server accepts"


@pytest.mark.anyio
async def test_case_e_mcp_pend_07_full_page_with_no_next_place_names_no_next_place(fake_api) -> None:
    """E-mcp-pend-07: a full page with no next place is refused with "names no next place",
    whether next_after is missing (the SDK refuses the page) or does not move forward."""
    full = [_sealed(i) for i in range(1, 501)]
    for page in ({"events": full, "newest": 900}, {"events": full, "next_after": 0, "newest": 900}):
        api = fake_api(lambda e, page=page: (200, page, {}) if e["path"] == "/signals" else key_check(e))
        async with connect(Config(base_url=api.base_url, feed_key=FEED_KEY)) as client:
            res = await client.call_tool("list_pending_signoffs", {})
        assert res.is_error
        assert result_json(res)["error"] == "The Verdifax API's feed page names no next place", result_json(res)


@pytest.mark.anyio
async def test_case_e_mcp_seal_09_a_422_with_no_record_hash_is_an_unsealed_answer(fake_api) -> None:
    """E-mcp-seal-09 (case-list correction): a 422 answer with no record_hash is the contract's
    ordinary answer, sealed false and outcome not_completed ("the answer carries the receipt when
    one was sealed"), keeping the run id and the server's answer."""
    answer = {"ok": False, "error": "policy refused", "run_id": 43}
    api = fake_api(lambda e: (422, answer, {}) if e["path"] == "/execute" else key_check(e))
    async with connect(Config(base_url=api.base_url, api_key=MEMBER_KEY)) as client:
        res = await client.call_tool("seal_decision", SEAL_ARGS)
    assert not res.is_error, res.content[0].text
    out = res.structured_content
    assert (out["sealed"], out["outcome"], out["record_hash"], out["run_id"], out["answer"]) == (False, "not_completed", None, 43, answer)


@pytest.mark.anyio
async def test_case_e_mcp_seal_12_an_answer_without_run_id_is_a_tool_error(fake_api) -> None:
    """E-mcp-seal-12: a 200 answer that names no run is a tool error. The server's /execute answer
    carries no outcome field, so an answer without one is still a run result (case-list correction)."""
    answers = iter([
        {"ok": True, "record_hash": "9" * 64, "outcome": "completed"},
        {"ok": True, "run_id": 0, "record_hash": "9" * 64},
        {"ok": True, "run_id": 42, "record_hash": "9" * 64},
    ])
    api = fake_api(lambda e: (200, next(answers), {}) if e["path"] == "/execute" else key_check(e))
    async with connect(Config(base_url=api.base_url, api_key=MEMBER_KEY)) as client:
        no_run_id = await client.call_tool("seal_decision", SEAL_ARGS)
        zero_run_id = await client.call_tool("seal_decision", SEAL_ARGS)
        no_outcome = await client.call_tool("seal_decision", SEAL_ARGS)
    for res in (no_run_id, zero_run_id):
        assert res.is_error, res.content[0].text
        assert result_json(res)["error"] == "The Verdifax API did not answer with a run result"
    assert not no_outcome.is_error, no_outcome.content[0].text
    out = no_outcome.structured_content
    assert (out["sealed"], out["outcome"], out["run_id"]) == (True, "completed", 42)


@pytest.mark.anyio
async def test_case_e_mcp_seal_32_a_halted_answer_is_not_completed(fake_api) -> None:
    """E-mcp-seal-32: a 200 answer whose outcome is halted keeps it in the answer, and the
    tool's own outcome is not_completed, not completed."""
    answer = {"ok": True, "run_id": 44, "record_hash": "7" * 64, "outcome": "halted"}
    api = fake_api(lambda e: (200, answer, {}) if e["path"] == "/execute" else key_check(e))
    async with connect(Config(base_url=api.base_url, api_key=MEMBER_KEY)) as client:
        res = await client.call_tool("seal_decision", SEAL_ARGS)
    assert not res.is_error, res
    out = res.structured_content
    assert (out["outcome"], out["answer"]["outcome"], out["sealed"], out["run_id"]) == ("not_completed", "halted", True, 44)


@pytest.mark.anyio
async def test_case_e_mcp_par_18_python_reports_unknown_when_version_fails(workdir, tmp_path) -> None:
    """E-mcp-par-18 (case-list correction): verdifax-verify --version fails, so the version is
    reported as "unknown" and the check still runs, as in Go and TypeScript."""
    path = tmp_path / "verdifax-verify"
    path.write_text('#!/bin/sh\nif [ "$1" = "--version" ]; then exit 3; fi\necho "{}"\n')
    path.chmod(0o755)
    async with connect(Config(base_url="http://127.0.0.1:9", workdir=str(workdir), verifier_path=str(path))) as client:
        res = await client.call_tool("verify_record", {"path": "records/bundle.json"})
    assert not res.is_error, res.content[0].text
    assert (res.structured_content["verifier"]["version"], res.structured_content["outcome"]) == ("unknown", "verified")


@pytest.mark.anyio
async def test_case_e_mcp_par_16_python_refuses_a_page_whose_head_is_not_a_feed_head(fake_api) -> None:
    """E-mcp-par-16 (case-list correction, Python half): a feed page with head {} is refused by the
    Python SDK as not a verdifax.feed-head.v1 statement, after one page; it is not read as no head."""
    full = [_sealed(i + 1) for i in range(500)]

    def handler(e: dict):
        if e["path"] != "/signals":
            return key_check(e)
        if int(e["query"]["after"][0]) == 0:
            return (200, {"events": full, "next_after": 500, "newest": 501, "head": {}}, {})
        return (200, {"events": [_sealed(501)], "next_after": 501, "newest": 501}, {})

    api = fake_api(handler)
    async with connect(Config(base_url=api.base_url, feed_key=FEED_KEY)) as client:
        res = await client.call_tool("list_pending_signoffs", {})
    assert res.is_error
    assert result_json(res)["error"] == "GET /signals returned a head that is not verdifax.feed-head.v1", result_json(res)
    assert len([r for r in api.requests if r["path"] == "/signals"]) == 1


@pytest.mark.anyio
async def test_case_e_mcp_pol_08_par_13_a_policy_file_that_is_not_utf8_is_refused(fake_api, workdir) -> None:
    """E-mcp-pol-08 and E-mcp-par-13 (Python half): a policy file that is not UTF-8 is refused before
    sending, as Go refuses it, instead of failing with "The tool failed"; a valid file with a BOM is sent as read."""
    (workdir / "latin1.json").write_bytes(b'{"policy_id":"caf\xe9"}')
    (workdir / "cut.json").write_bytes(b"{}\xc3")
    (workdir / "bom.json").write_bytes(b"\xef\xbb\xbf{}")
    answer = {"ok": True, "sealed": False, "outcome": "allow", "fired_rule_id": "r", "reason_code": "T"}
    api = fake_api(lambda e: (200, answer, {}) if e["path"] == "/policies/test" else key_check(e))
    async with connect(Config(base_url=api.base_url, api_key=MEMBER_KEY, workdir=str(workdir))) as client:
        for name in ("latin1.json", "cut.json"):
            res = await client.call_tool("test_policy", {"inputs": {}, "document_path": name})
            assert res.is_error, name
            assert result_json(res)["error"] == "document_path is not valid UTF-8, so it could not be sent unchanged"
        assert [r for r in api.requests if r["path"] == "/policies/test"] == []
        ok = await client.call_tool("test_policy", {"inputs": {}, "document_path": "bom.json"})
    assert not ok.is_error, ok.content[0].text
    sent = [r for r in api.requests if r["path"] == "/policies/test"]
    assert len(sent) == 1 and json.loads(sent[0]["body"])["document"] == "﻿{}"
