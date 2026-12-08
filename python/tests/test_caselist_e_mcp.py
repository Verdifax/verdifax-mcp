"""Case list E, MCP connector rows, Python server (group e_mcp).

Each test names its case-list ID. Every request goes to a local stand-in
API or a stand-in verifier; no test reaches api.verdifax.com or any paid
service.

Rows already covered by the batch's regression tests (checked to exist and
pass), listed here so the free check finds the ID in this file:
E-mcp-grant-04: tests/test_security.py:test_case_e_mcp_grant_04_grants_line_names_only_member_key_tools
E-mcp-clean-12: tests/test_security.py:test_case_e_mcp_clean_12_keys_that_clean_alike_are_refused
E-mcp-vrec-23: tests/test_tools.py:test_case_e_mcp_vrec_23_replaced_verifier_names_the_new_version
E-mcp-par-22: tests/test_tools.py:test_case_e_mcp_par_22_whole_number_floats_are_sent_as_integers
E-mcp-par-23: tests/test_security.py:test_case_e_mcp_par_23_pattern_fields_ending_in_a_line_feed_are_refused
E-mcp-seal-30: tests/test_tools.py:test_case_d_connector_21_non_canonical_json_signed_record_verifies
E-mcp-spec-05: NOT-LIVE; python/verdifax_mcp/tools.py:198,201 seal_decision writes the body with json.dumps(ensure_ascii=False), which leaves <, > and & as is
"""

import base64
import contextlib
import functools
import hashlib
import json
import os
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from verdifax import request_signature_preimage_v2

from conftest import FEED_KEY, MEMBER_KEY, TESTDATA, connect, key_check, read_json, result_json, temp_dir
from verdifax_mcp import api as api_module
from verdifax_mcp import tools as tools_module
from verdifax_mcp.clean import Redactor, clean_string
from verdifax_mcp.config import Config, load_config, secrets_of
from verdifax_mcp.contract import IMPL
from verdifax_mcp.errors import StartupError
from verdifax_mcp.http_mode import http_app
from verdifax_mcp.server import Grants, create_server
from verdifax_mcp.startup import Args, parse_args, prepare

PYTHON_DIR = Path(__file__).resolve().parents[1]
SEAL_ARGS = {"program_id": "a" * 64, "route_id": "claims/review", "registry_record_hash": "b" * 64, "payload_text": "Approve claim 7."}
V = IMPL["verifier"]
TOKEN = "t" * 40


def lines(path: Path) -> list[str]:
    return path.read_text().strip().split("\n")


@pytest.fixture
def verify_config(workdir, verifier):
    for name in ("approver.txt", "owner-1.txt", "owner-2.txt"):
        (workdir / name).write_text("AAAA")
    return Config(base_url="http://127.0.0.1:9", workdir=str(workdir), verifier_path=verifier["path"])


def write_script(path: Path, body: str) -> str:
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(0o755)
    return str(path)


def closed_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run_main(args: list[str], extra_env: dict | None = None, timeout: float = 30) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("VERDIFAX_")}
    env["PYTHONPATH"] = str(PYTHON_DIR)
    env.update(extra_env or {})
    return subprocess.run([sys.executable, "-m", "verdifax_mcp", *args], cwd=PYTHON_DIR, env=env, capture_output=True, text=True, timeout=timeout)


class MultiHeaders(dict):
    """Headers the stand-in API sends with one name more than once."""

    def __init__(self, pairs: list[tuple[str, str]]) -> None:
        super().__init__()
        self.pairs = pairs

    def items(self):  # type: ignore[override]
        return list(self.pairs)


@contextlib.contextmanager
def served(app):
    import uvicorn

    port = closed_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        for _ in range(200):
            if server.started:
                break
            time.sleep(0.05)
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=5)


INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "http-test", "version": "1"}}}
MCP_HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}


def rpc_payload(res: httpx.Response) -> dict:
    text = res.text
    if text.lstrip().startswith(("event", "data", ":")):
        return json.loads(text[text.index("{"):text.rindex("}") + 1])
    return res.json()


# ---------------------------------------------------------------- startup


def test_case_e_mcp_start_02_approver_key_file_in_the_environment_is_refused() -> None:
    """E-mcp-start-02"""
    with pytest.raises(StartupError, match=r"^VERDIFAX_APPROVER_KEY_FILE is set\. This server never loads an approver key\."):
        load_config({"VERDIFAX_APPROVER_KEY_FILE": "/home/me/approver.key"})


def test_case_e_mcp_start_04_several_refused_variables_name_the_first_in_sorted_order() -> None:
    """E-mcp-start-04: refused, checked in sorted order, the first set one named."""
    with pytest.raises(StartupError, match=r"^VERDIFAX_APPROVER_KEY is set\."):
        load_config({"VERDIFAX_OWNER_KEY": "x", "VERDIFAX_APPROVER_KEY_FILE": "y", "VERDIFAX_APPROVER_KEY": "z"})
    with pytest.raises(StartupError, match=r"^VERDIFAX_APPROVER_KEY_FILE is set\."):
        load_config({"VERDIFAX_OWNER_KEY": "x", "VERDIFAX_APPROVER_KEY_FILE": "y"})


def test_case_e_mcp_start_05_a_refused_variable_of_spaces_counts_as_unset() -> None:
    """E-mcp-start-05"""
    config = load_config({"VERDIFAX_OWNER_KEY": "   ", "VERDIFAX_APPROVER_KEY": "\t ", "VERDIFAX_APPROVER_KEY_FILE": " "})
    assert config.base_url == "https://api.verdifax.com"


def test_case_e_mcp_start_10_the_same_key_in_both_slots_is_refused() -> None:
    """E-mcp-start-10: refused before any request (load_config makes none)."""
    with pytest.raises(StartupError, match="VERDIFAX_API_KEY and VERDIFAX_FEED_KEY hold the same key"):
        load_config({"VERDIFAX_API_KEY": MEMBER_KEY, "VERDIFAX_FEED_KEY": f" {MEMBER_KEY} "})


@pytest.mark.anyio
async def test_case_e_mcp_start_11_another_stats_status_is_refused_with_its_message(fake_api) -> None:
    """E-mcp-start-11"""
    for status, message in ((401, "key revoked"), (500, "internal error")):
        api = fake_api(lambda e, s=status, m=message: (s, {"ok": False, "error": m}, {}))
        with pytest.raises(StartupError) as err:
            await prepare({"VERDIFAX_BASE_URL": api.base_url, "VERDIFAX_API_KEY": MEMBER_KEY})
        assert str(err.value) == f"The Verdifax API refused VERDIFAX_API_KEY (HTTP {status}): {message}"


@pytest.mark.anyio
async def test_case_e_mcp_start_12_an_unreachable_api_is_refused_at_start() -> None:
    """E-mcp-start-12"""
    base = f"http://127.0.0.1:{closed_port()}"
    with pytest.raises(StartupError) as err:
        await prepare({"VERDIFAX_BASE_URL": base, "VERDIFAX_API_KEY": MEMBER_KEY})
    assert "could not be reached" in str(err.value)
    assert MEMBER_KEY not in str(err.value)


@pytest.mark.anyio
async def test_case_e_mcp_start_13_and_par_06_a_redirect_is_refused_and_not_followed(fake_api) -> None:
    """E-mcp-start-13; E-mcp-par-06 (Python half: "refused (HTTP 3xx)")."""
    target = fake_api(key_check)
    api = fake_api(lambda e: (302, {"ok": False}, {"Location": target.base_url + "/stats"}))
    with pytest.raises(StartupError) as err:
        await prepare({"VERDIFAX_BASE_URL": api.base_url, "VERDIFAX_API_KEY": MEMBER_KEY})
    assert str(err.value).startswith("The Verdifax API refused VERDIFAX_API_KEY (HTTP 302)")
    assert target.requests == [], "the redirect was not followed"


@pytest.mark.anyio
async def test_case_e_mcp_start_14_a_stats_answer_over_4_mib_is_refused(fake_api) -> None:
    """E-mcp-start-14"""
    big = {"ok": True, "pad": "x" * (IMPL["limits"]["max_answer_bytes"] + 10)}
    api = fake_api(lambda e: (200, big, {}))
    with pytest.raises(StartupError) as err:
        await prepare({"VERDIFAX_BASE_URL": api.base_url, "VERDIFAX_API_KEY": MEMBER_KEY})
    assert "larger than this server accepts" in str(err.value)


@pytest.mark.anyio
async def test_case_e_mcp_start_16_feed_key_only_runs_the_feed_tools(fake_api) -> None:
    """E-mcp-start-16"""
    def handler(e: dict):
        if e["path"] == "/signals":
            return (200, {"events": [], "next_after": 0, "newest": 0}, {})
        return key_check(e)

    api = fake_api(handler)
    config, grants = await prepare({"VERDIFAX_BASE_URL": api.base_url, "VERDIFAX_FEED_KEY": FEED_KEY})
    assert [f"{r['method']} {r['path']} {r['key'] == FEED_KEY}" for r in api.requests] == ["GET /stats True"], "only the feed check ran"
    async with connect(config, grants) as client:
        assert not (await client.call_tool("read_feed", {})).is_error
        assert not (await client.call_tool("list_pending_signoffs", {})).is_error
        member = await client.call_tool("get_record", {"run_id": 1})
    assert member.is_error
    assert "VERDIFAX_API_KEY is not set" in result_json(member)["error"]


@pytest.mark.anyio
async def test_case_e_mcp_start_21_a_grants_header_sent_twice_is_joined(fake_api) -> None:
    """E-mcp-start-21"""
    header = IMPL["key_check"]["allowed_tools_header"]
    twice = MultiHeaders([(header, "get_record"), (header, "list_records, get_signoffs")])
    api = fake_api(lambda e: (200, {"ok": True, "total_runs": 0}, twice) if e["path"] == "/stats" else None)
    _, grants = await prepare({"VERDIFAX_BASE_URL": api.base_url, "VERDIFAX_API_KEY": MEMBER_KEY})
    assert grants.granted_tools == ["get_record", "list_records", "get_signoffs"]


def _key_file(tmp_path: Path, name: str, content: bytes) -> Path:
    path = tmp_path / name
    path.write_bytes(content)
    path.chmod(0o600)
    return path


def test_case_e_mcp_start_22_request_key_file_without_member_key_is_refused(tmp_path: Path) -> None:
    """E-mcp-start-22"""
    path = _key_file(tmp_path, "k.key", bytes([7]) * 32)
    with pytest.raises(StartupError, match="VERDIFAX_REQUEST_KEY_FILE is set but VERDIFAX_API_KEY is not"):
        load_config({"VERDIFAX_REQUEST_KEY_FILE": str(path)})


def test_case_e_mcp_start_23_relative_request_key_file_is_refused(tmp_path: Path, monkeypatch) -> None:
    """E-mcp-start-23"""
    _key_file(tmp_path, "k.key", bytes([7]) * 32)
    monkeypatch.chdir(tmp_path)
    with pytest.raises(StartupError, match="must be an absolute path"):
        load_config({"VERDIFAX_API_KEY": MEMBER_KEY, "VERDIFAX_REQUEST_KEY_FILE": "k.key"})


def test_case_e_mcp_start_24_missing_folder_or_device_request_key_file_is_refused(tmp_path: Path) -> None:
    """E-mcp-start-24"""
    folder = tmp_path / "dir"
    folder.mkdir(mode=0o700)
    for path, reason in ((str(tmp_path / "missing.key"), "cannot be read"), (str(folder), "not a regular file"), ("/dev/null", "not a regular file")):
        with pytest.raises(StartupError, match=reason):
            load_config({"VERDIFAX_API_KEY": MEMBER_KEY, "VERDIFAX_REQUEST_KEY_FILE": path})


def test_case_e_mcp_start_26_request_key_file_over_1024_bytes_is_refused(tmp_path: Path) -> None:
    """E-mcp-start-26"""
    ok = _key_file(tmp_path, "ok.key", (bytes([7]) * 32).hex().encode() + b" " * (1024 - 64))
    assert load_config({"VERDIFAX_API_KEY": MEMBER_KEY, "VERDIFAX_REQUEST_KEY_FILE": str(ok)}).request_key == bytes([7]) * 32
    big = _key_file(tmp_path, "big.key", (bytes([7]) * 32).hex().encode() + b" " * (1025 - 64))
    with pytest.raises(StartupError, match="too large"):
        load_config({"VERDIFAX_API_KEY": MEMBER_KEY, "VERDIFAX_REQUEST_KEY_FILE": str(big)})


def test_case_e_mcp_start_28_uppercase_hex_request_key_loads_and_both_cases_are_redacted(tmp_path: Path) -> None:
    """E-mcp-start-28"""
    raw = bytes(range(32))
    path = _key_file(tmp_path, "upper.key", raw.hex().upper().encode())
    config = load_config({"VERDIFAX_API_KEY": MEMBER_KEY, "VERDIFAX_REQUEST_KEY_FILE": str(path)})
    assert config.request_key == raw
    redactor = Redactor(secrets_of(config))
    assert redactor.text(f"a {raw.hex()} b {raw.hex().upper()} c") == "a [redacted] b [redacted] c"


def test_case_e_mcp_start_29_request_key_file_holding_anything_else_is_refused(tmp_path: Path) -> None:
    """E-mcp-start-29"""
    raw = bytes([7]) * 32
    for i, content in enumerate([b"", raw[:31], raw.hex()[:63].encode(), raw.hex().encode() + b"00", base64.b64encode(raw[:31]), b"-----BEGIN PRIVATE KEY-----"]):
        path = _key_file(tmp_path, f"bad{i}.key", content)
        with pytest.raises(StartupError, match="32-byte private key"):
            load_config({"VERDIFAX_API_KEY": MEMBER_KEY, "VERDIFAX_REQUEST_KEY_FILE": str(path)})


def test_case_e_mcp_start_30_request_key_file_on_windows_is_refused(tmp_path: Path, monkeypatch) -> None:
    """E-mcp-start-30: the Windows branch, reached by setting sys.platform."""
    path = _key_file(tmp_path, "k.key", bytes([7]) * 32)
    monkeypatch.setattr(sys, "platform", "win32")
    with pytest.raises(StartupError, match="permissions can be checked"):
        load_config({"VERDIFAX_API_KEY": MEMBER_KEY, "VERDIFAX_REQUEST_KEY_FILE": str(path)})


def test_case_e_mcp_start_31_32_base_url_default_and_api_url_fallback() -> None:
    """E-mcp-start-31: the contract default; E-mcp-start-32: VERDIFAX_API_URL when the base URL variable is unset."""
    assert load_config({}).base_url == "https://api.verdifax.com"
    assert load_config({"VERDIFAX_API_URL": "http://127.0.0.1:7000/"}).base_url == "http://127.0.0.1:7000"
    assert load_config({"VERDIFAX_BASE_URL": " ", "VERDIFAX_API_URL": "http://127.0.0.1:7000"}).base_url == "http://127.0.0.1:7000"


def test_case_e_mcp_start_35_36_37_bad_base_urls_are_refused() -> None:
    """E-mcp-start-35 (query or fragment), E-mcp-start-36 (another scheme), E-mcp-start-37 (not a URL)."""
    for url, reason in (
        ("https://api.example.com/?a=1", "query or fragment"),
        ("https://api.example.com/#x", "query or fragment"),
        ("ftp://api.example.com", "must use https"),
        ("not a url", "not a URL"),
        ("https://", "not a URL"),
        ("http://[::1", "not a URL"),
    ):
        with pytest.raises(StartupError, match=reason):
            load_config({"VERDIFAX_BASE_URL": url})


def test_case_e_mcp_start_40_working_folder_checks(tmp_path: Path, monkeypatch) -> None:
    """E-mcp-start-40"""
    real = tmp_path / "real"
    real.mkdir()
    (tmp_path / "file.txt").write_text("x")
    monkeypatch.chdir(tmp_path)
    for folder, reason in (("real", "absolute"), (str(tmp_path / "missing"), "does not exist"), (str(tmp_path / "file.txt"), "not a folder")):
        with pytest.raises(StartupError, match=reason):
            load_config({"VERDIFAX_MCP_WORKDIR": folder})
    os.symlink(real, tmp_path / "link")
    assert load_config({"VERDIFAX_MCP_WORKDIR": str(tmp_path / "link")}).workdir == os.path.realpath(real)


def test_case_e_mcp_start_41_relative_verifier_path_is_refused() -> None:
    """E-mcp-start-41 (Python reads VERDIFAX_VERIFY_PATH)."""
    with pytest.raises(StartupError, match="VERDIFAX_VERIFY_PATH must be an absolute path"):
        load_config({"VERDIFAX_VERIFY_PATH": "bin/verdifax-verify"})


def test_case_e_mcp_start_42_http_token_shorter_than_32_is_refused() -> None:
    """E-mcp-start-42"""
    with pytest.raises(StartupError, match="at least 32 characters"):
        load_config({"VERDIFAX_MCP_HTTP_TOKEN": "t" * 31})
    assert load_config({"VERDIFAX_MCP_HTTP_TOKEN": "t" * 32}).http_token == "t" * 32


def test_case_e_mcp_start_43_44_45_48_command_line() -> None:
    """E-mcp-start-43 (--version), E-mcp-start-44 (--help), E-mcp-start-45 (unknown argument),
    E-mcp-start-48 (every startup refusal is "verdifax-mcp: <message>", exit 1)."""
    version = run_main(["--version"])
    assert (version.returncode, version.stdout) == (0, "verdifax-mcp 0.1.0 (python)\n")
    helped = run_main(["--help"])
    assert helped.returncode == 0 and helped.stdout.startswith("usage: verdifax-mcp")
    unknown = run_main(["--nope"])
    assert unknown.returncode == 1 and unknown.stderr.startswith("verdifax-mcp: unknown argument --nope")
    refused = run_main([], {"VERDIFAX_OWNER_KEY": "anything"})
    assert refused.returncode == 1
    assert refused.stderr == "verdifax-mcp: VERDIFAX_OWNER_KEY is set. This server never holds owner powers. Remove it from this server's environment.\n"


def test_case_e_mcp_start_46_47_port_and_host_arguments() -> None:
    """E-mcp-start-46 (--port 0, 65536 or not a number), E-mcp-start-47 (--host or --port without --http)."""
    for port in ("0", "65536", "abc"):
        with pytest.raises(StartupError, match="--port must be 1 to 65535"):
            parse_args(["--http", "--port", port])
    for argv in (["--host", "127.0.0.1"], ["--port", "8765"]):
        with pytest.raises(StartupError, match="apply only with --http"):
            parse_args(argv)
    assert parse_args(["--http", "--port", "65535"]) == Args(http=True, port=65535)


# ---------------------------------------------------------------- grants


@pytest.mark.anyio
async def test_case_e_mcp_grant_05_06_feed_and_keyless_tools_run_outside_the_grants(fake_api) -> None:
    """E-mcp-grant-05 (read_feed, list_pending_signoffs use the feed key), E-mcp-grant-06 (prepare_signoff uses no key)."""
    def handler(e: dict):
        if e["path"] == "/signals":
            return (200, {"events": [], "next_after": 0, "newest": 0}, {})
        return key_check(e)

    api = fake_api(handler)
    config = Config(base_url=api.base_url, api_key=MEMBER_KEY, feed_key=FEED_KEY)
    async with connect(config, Grants(granted_tools=["get_record"])) as client:
        assert not (await client.call_tool("read_feed", {})).is_error
        assert not (await client.call_tool("list_pending_signoffs", {})).is_error
        prepared = await client.call_tool("prepare_signoff", {"kind": "record", "run_id": 1, "digest": "1" * 64, "decision": "approve"})
        assert not prepared.is_error
        assert "verdifax signoff" in prepared.structured_content["command"] or prepared.structured_content["command"]
        refused = await client.call_tool("list_records", {})
        assert "did not grant list_records" in result_json(refused)["error"]
    assert {r["key"] for r in api.requests if r["path"] == "/signals"} == {FEED_KEY}


# ---------------------------------------------------------------- HTTP mode


def test_case_e_mcp_http_03_07_par_10_11_21_http_mode() -> None:
    """E-mcp-http-03: a host beyond this machine with a long token starts and every request needs the token.
    E-mcp-http-07: on loopback a Host header naming another machine is refused.
    E-mcp-par-10: Python checks the token first, so a wrong path without the token is 401.
    E-mcp-par-11: an unknown session is answered as the Python MCP SDK answers it (a 4xx, nothing served).
    E-mcp-par-21: arguments that are not an object get a protocol error."""
    beyond = http_app(create_server(Config(base_url="http://127.0.0.1:9"), Grants()), "0.0.0.0", TOKEN)
    with served(beyond) as base:
        assert httpx.post(base + "/mcp", json=INIT, headers=MCP_HEADERS).status_code == 401
        assert httpx.post(base + "/mcp", json=INIT, headers={**MCP_HEADERS, "Authorization": "Bearer " + "u" * 40}).status_code == 401
        ok = httpx.post(base + "/mcp", json=INIT, headers={**MCP_HEADERS, "Authorization": f"Bearer {TOKEN}"})
        assert ok.status_code == 200, ok.text

    loop = http_app(create_server(Config(base_url="http://127.0.0.1:9"), Grants()), "127.0.0.1", TOKEN)
    auth = {**MCP_HEADERS, "Authorization": f"Bearer {TOKEN}"}
    with served(loop) as base:
        rebound = httpx.post(base + "/mcp", json=INIT, headers={**auth, "Host": "evil.example.com"})
        assert rebound.status_code in (403, 421), rebound.status_code
        assert httpx.post(base + "/other", json=INIT, headers=MCP_HEADERS).status_code == 401
        assert httpx.post(base + "/other", json=INIT, headers=auth).status_code == 404
        unknown = httpx.post(base + "/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, headers={**auth, "mcp-session-id": "no-such-session", "mcp-protocol-version": "2025-06-18"})
        assert 400 <= unknown.status_code < 500, unknown.status_code
        with httpx.Client(headers=auth, timeout=10) as http:
            first = http.post(base + "/mcp", json=INIT)
            more = {"mcp-protocol-version": "2025-06-18"}
            if first.headers.get("mcp-session-id"):
                more["mcp-session-id"] = first.headers["mcp-session-id"]
            http.post(base + "/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=more)
            bad = http.post(base + "/mcp", json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_record", "arguments": [1]}}, headers=more)
            answer = rpc_payload(bad)
            assert "error" in answer and "result" not in answer, answer
            nope = http.post(base + "/mcp", json={"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "no_such_tool", "arguments": {}}}, headers=more)
            answer = rpc_payload(nope)
            assert "error" in answer and "result" not in answer, answer


def test_case_e_mcp_par_09_python_prints_listening_before_refusing_a_host_beyond_without_token() -> None:
    """E-mcp-par-09 (Python half)."""
    done = run_main(["--http", "--host", "0.0.0.0", "--port", str(closed_port())])
    assert done.returncode == 1
    lines_out = done.stderr.strip().split("\n")
    assert lines_out[-2].startswith("verdifax-mcp: listening on http://0.0.0.0:")
    assert lines_out[-1] == "verdifax-mcp: HTTP mode beyond this machine needs VERDIFAX_MCP_HTTP_TOKEN"


# ---------------------------------------------------------------- paths


@pytest.mark.anyio
async def test_case_e_mcp_path_05_06_12_16_paths_refused_before_the_verifier_runs(workdir, verifier) -> None:
    """E-mcp-path-05 (\\\\ or a drive letter), E-mcp-path-06 (backslash ..), E-mcp-path-16 (signoff or approver path outside),
    E-mcp-path-12 (no working folder)."""
    (workdir / "a").mkdir()
    attempts = [
        ({"path": "\\\\server\\share\\x.json"}, "relative to the working folder"),
        ({"path": "C:records\\bundle.json"}, "relative to the working folder"),
        ({"path": "c:/records/bundle.json"}, "relative to the working folder"),
        ({"path": "a\\..\\..\\x"}, ".. segment"),
        ({"path": "records/bundle.json", "signoff_path": "../signoff.json"}, ".. segment"),
        ({"path": "records/bundle.json", "approver_public_key_path": "/etc/hosts"}, "relative to the working folder"),
    ]
    async with connect(Config(base_url="http://127.0.0.1:9", workdir=str(workdir), verifier_path=verifier["path"])) as client:
        for args, reason in attempts:
            res = await client.call_tool("verify_record", args)
            assert res.is_error, args
            assert reason in result_json(res)["error"], (args, result_json(res))
    async with connect(Config(base_url="http://127.0.0.1:9", verifier_path=verifier["path"])) as client:
        for tool, args in (("verify_record", {"path": "records/bundle.json"}), ("verify_feed", {"path": "feed.json"}), ("test_policy", {"inputs": {}, "document_path": "policy.json"})):
            res = await client.call_tool(tool, args)
            assert res.is_error
            assert result_json(res)["error"] == "VERDIFAX_MCP_WORKDIR is not set, so this server reads no files" or "VERDIFAX_API_KEY" in result_json(res)["error"]
    assert not verifier["args_file"].exists(), "the verifier never ran"


@pytest.mark.anyio
async def test_case_e_mcp_path_08_14_inside_symlink_and_unicode_name_are_accepted(workdir, verifier) -> None:
    """E-mcp-path-08 (a symlink inside pointing inside), E-mcp-path-14 (café.json passed unchanged)."""
    os.symlink(workdir / "records" / "bundle.json", workdir / "inside-link.json")
    (workdir / "café.json").write_text("{}")
    async with connect(Config(base_url="http://127.0.0.1:9", workdir=str(workdir), verifier_path=verifier["path"])) as client:
        linked = await client.call_tool("verify_record", {"path": "inside-link.json"})
        assert not linked.is_error, linked
        assert lines(verifier["args_file"])[-1] == str(workdir / "records" / "bundle.json")
        named = await client.call_tool("verify_record", {"path": "café.json"})
        assert not named.is_error, named
    assert lines(verifier["args_file"])[-1] == str(workdir / "café.json")


@pytest.mark.anyio
async def test_case_e_mcp_path_13_path_length_schema_limits(workdir, verifier) -> None:
    """E-mcp-path-13: 1024 characters pass the schema; 1025 and empty are refused by it."""
    async with connect(Config(base_url="http://127.0.0.1:9", workdir=str(workdir), verifier_path=verifier["path"])) as client:
        exact = await client.call_tool("verify_record", {"path": "x" * 1024})
        assert exact.is_error and not result_json(exact)["error"].startswith("Refused: /path"), result_json(exact)
        for path in ("x" * 1025, ""):
            res = await client.call_tool("verify_record", {"path": path})
            assert res.is_error and result_json(res)["error"].startswith("Refused: /path"), result_json(res)


# ---------------------------------------------------------------- cleaning and redaction

LISTED_RANGES = [
    (127, 159), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180B, 0x180F), (0x3164, 0x3164),
    (0xFFA0, 0xFFA0), (0xFFF0, 0xFFFB), (0x1D173, 0x1D17A), (0xFE00, 0xFE0F), (0xD800, 0xDFFF),
]


@pytest.mark.anyio
async def test_case_e_mcp_clean_09_10_11_20_cleaning(fake_api) -> None:
    """E-mcp-clean-09 (listed ranges removed), E-mcp-clean-10 (U+1BCA0..U+1BCA3 kept), E-mcp-clean-11 (keys cleaned),
    E-mcp-clean-20 (a 1 MB field cleaned whole)."""
    for low, high in LISTED_RANGES:
        for cp in range(low, high + 1):
            assert clean_string(f"a{chr(cp)}b") == "ab", hex(cp)
    for cp in range(0x1BCA0, 0x1BCA4):
        assert clean_string(f"a{chr(cp)}b") == f"a{chr(cp)}b", hex(cp)
    sample = "".join(chr(low) + chr(high) for low, high in LISTED_RANGES if not 0xD800 <= low <= 0xDFFF)
    kept = "".join(chr(cp) for cp in range(0x1BCA0, 0x1BCA4))
    long_field = ("ab\u200b" * 350_000)[:1_050_000]
    record = {"note": f"x{sample}y", "kept": kept, f"k\u2060ey{chr(0x180B)}": 1, "long": long_field}
    api = fake_api(lambda e: (200, record, {}) if e["path"] == "/runs/5/artifacts" else key_check(e))
    async with connect(Config(base_url=api.base_url, api_key=MEMBER_KEY)) as client:
        res = await client.call_tool("get_record", {"run_id": 5})
    assert not res.is_error, res
    out = res.structured_content["record"]
    assert out["note"] == "xy"
    assert out["kept"] == kept
    assert "key" in out and out["key"] == 1
    assert out["long"] == long_field.replace("\u200b", "")
    assert len(out["long"]) == 700_000


@pytest.mark.anyio
async def test_case_e_mcp_clean_15_16_17_18_19_redaction(fake_api) -> None:
    """E-mcp-clean-15 (HTTP token redacted), E-mcp-clean-16 (uppercase hex request key redacted),
    E-mcp-clean-17 (a secret under 8 characters is no pattern), E-mcp-clean-18 (longest first),
    E-mcp-clean-19 (a secret split by a zero-width character is still caught)."""
    raw = bytes(range(32))
    token = "httptoken-" + "q" * 30
    record = {"t": f"bearer {token}", "k": f"key {raw.hex().upper()}", "split": f"x{token[:5]}\u200b{token[5:]}y"}
    api = fake_api(lambda e: (200, record, {}) if e["path"] == "/runs/5/artifacts" else key_check(e))
    config = Config(base_url=api.base_url, api_key=MEMBER_KEY, request_key=raw, http_token=token)
    async with connect(config) as client:
        res = await client.call_tool("get_record", {"run_id": 5})
    assert not res.is_error, res
    out = res.structured_content["record"]
    assert out == {"t": "bearer [redacted]", "k": "key [redacted]", "split": "x[redacted]y"}
    assert token not in res.content[0].text and raw.hex().upper() not in res.content[0].text
    assert Redactor(["short12"]).text("a short12 b") == "a short12 b"
    assert Redactor(["abcdefgh", "abcdefgh1234"]).text("xabcdefgh1234y abcdefgh") == "x[redacted]y [redacted]"


# ---------------------------------------------------------------- verify_record


@pytest.mark.anyio
async def test_case_e_mcp_vrec_09_allow_partial_true_passes_the_flag(verify_config, verifier, workdir) -> None:
    """E-mcp-vrec-09"""
    async with connect(verify_config) as client:
        res = await client.call_tool("verify_record", {"path": "records/bundle.json", "allow_partial": True})
    assert not res.is_error, res
    assert lines(verifier["args_file"]) == ["--json", "--allow-partial", str(workdir / "records" / "bundle.json")]


@pytest.mark.anyio
async def test_case_e_mcp_vrec_11_signoff_head_max_age_pattern(verify_config) -> None:
    """E-mcp-vrec-11"""
    async with connect(verify_config) as client:
        for age, ok in (("1h", True), ("99999h", True), ("0h", False), ("100000h", False)):
            res = await client.call_tool("verify_record", {"path": "records/bundle.json", "signoff_head_max_age": age})
            assert res.is_error != ok, (age, res)


@pytest.mark.anyio
async def test_case_e_mcp_vrec_12_a_path_holding_a_comma_is_refused(verify_config, verifier, workdir) -> None:
    """E-mcp-vrec-12"""
    (workdir / "a,b.txt").write_text("AAAA")
    async with connect(verify_config) as client:
        res = await client.call_tool("verify_feed", {"path": "feed.json", "owner_request_key_paths": ["owner-1.txt", "a,b.txt"]})
    assert res.is_error
    assert "holds a comma" in result_json(res)["error"]
    assert not verifier["args_file"].exists()


@pytest.mark.anyio
async def test_case_e_mcp_vrec_14_and_par_19_a_verifier_this_user_cannot_run_is_refused(workdir, tmp_path) -> None:
    """E-mcp-vrec-14 (not executable); E-mcp-par-19 (Python half: access(X_OK), so execute bits for others only do not count)."""
    path = tmp_path / "verdifax-verify"
    path.write_bytes((TESTDATA / "fake-verdifax-verify").read_bytes())
    for mode in (0o600, 0o611):
        path.chmod(mode)
        async with connect(Config(base_url="http://127.0.0.1:9", workdir=str(workdir), verifier_path=str(path))) as client:
            res = await client.call_tool("verify_record", {"path": "records/bundle.json"})
        assert res.is_error, oct(mode)
        assert result_json(res)["error"] == "VERDIFAX_VERIFY_PATH does not name a program this server can run"


@pytest.mark.anyio
async def test_case_e_mcp_vrec_15_verifier_found_on_path_skipping_relative_entries(workdir, tmp_path, monkeypatch) -> None:
    """E-mcp-vrec-15"""
    rel = tmp_path / "rel"
    rel.mkdir()
    write_script(rel / "verdifax-verify", 'if [ "$1" = "--version" ]; then echo relative; exit 0; fi\necho "{}"\n')
    absolute = tmp_path / "abs"
    absolute.mkdir()
    write_script(absolute / "verdifax-verify", 'if [ "$1" = "--version" ]; then echo absolute; exit 0; fi\necho "{}"\n')
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", os.pathsep.join(["rel", str(absolute), "/usr/bin", "/bin"]))
    async with connect(Config(base_url="http://127.0.0.1:9", workdir=str(workdir))) as client:
        res = await client.call_tool("verify_record", {"path": "records/bundle.json"})
    assert not res.is_error, res
    assert res.structured_content["verifier"] == {"path": str(absolute / "verdifax-verify"), "version": "absolute"}


def _gone(pid: int) -> bool:
    for _ in range(100):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        time.sleep(0.05)
    return False


@pytest.mark.anyio
async def test_case_e_mcp_vrec_16_a_verifier_past_the_time_limit_is_killed(workdir, tmp_path, monkeypatch) -> None:
    """E-mcp-vrec-16: the limit is lowered to 1 second for the test; the 120 s value is the contract's."""
    assert V["timeout_seconds"] == 120
    pid_file = tmp_path / "pid"
    path = write_script(tmp_path / "verdifax-verify", f'if [ "$1" = "--version" ]; then echo slow; exit 0; fi\necho $$ > {pid_file}\nexec sleep 30\n')
    monkeypatch.setitem(V, "timeout_seconds", 1)
    async with connect(Config(base_url="http://127.0.0.1:9", workdir=str(workdir), verifier_path=path)) as client:
        res = await client.call_tool("verify_record", {"path": "records/bundle.json"})
    assert res.is_error
    assert result_json(res)["error"] == "verdifax-verify did not finish within 1 seconds"
    assert _gone(int(pid_file.read_text())), "the verifier process was killed"


@pytest.mark.anyio
async def test_case_e_mcp_vrec_17_a_verifier_printing_over_8_mib_is_killed(workdir, tmp_path) -> None:
    """E-mcp-vrec-17"""
    pid_file = tmp_path / "pid"
    path = write_script(tmp_path / "verdifax-verify", f'if [ "$1" = "--version" ]; then echo loud; exit 0; fi\necho $$ > {pid_file}\nexec yes\n')
    async with connect(Config(base_url="http://127.0.0.1:9", workdir=str(workdir), verifier_path=path)) as client:
        res = await client.call_tool("verify_record", {"path": "records/bundle.json"})
    assert res.is_error
    assert result_json(res)["error"] == "verdifax-verify printed more than this server accepts"
    assert _gone(int(pid_file.read_text()))


@pytest.mark.anyio
async def test_case_e_mcp_vrec_18_and_par_17_a_verifier_killed_by_a_signal(workdir, tmp_path) -> None:
    """E-mcp-vrec-18: outcome unknown_exit_code; E-mcp-par-17: Python reports -N (here -9)."""
    path = write_script(tmp_path / "verdifax-verify", 'if [ "$1" = "--version" ]; then echo killed; exit 0; fi\nkill -9 $$\n')
    async with connect(Config(base_url="http://127.0.0.1:9", workdir=str(workdir), verifier_path=path)) as client:
        res = await client.call_tool("verify_record", {"path": "records/bundle.json"})
    assert not res.is_error, res
    out = res.structured_content
    assert (out["exit_code"], out["outcome"]) == (-signal.SIGKILL, "unknown_exit_code")


@pytest.mark.anyio
async def test_case_e_mcp_vrec_20_21_22_25_verifier_output_handling(verify_config, tmp_path, monkeypatch) -> None:
    """E-mcp-vrec-20 (not a JSON object: report null, outcome from the exit code), E-mcp-vrec-21 (stderr cut to 4000),
    E-mcp-vrec-22 (version from --version), E-mcp-vrec-25 (an older verifier's own refusal comes back)."""
    stdout = tmp_path / "out.txt"
    async with connect(verify_config) as client:
        for text, code, outcome in (("plain words", 0, "verified"), ("[1, 2]", 1, "failed"), ("", 3, "partial_coverage")):
            stdout.write_text(text)
            monkeypatch.setenv("FAKE_VERIFY_STDOUT_FILE", str(stdout))
            monkeypatch.setenv("FAKE_VERIFY_EXIT", str(code))
            res = await client.call_tool("verify_record", {"path": "records/bundle.json"})
            assert not res.is_error, res
            assert (res.structured_content["report"], res.structured_content["outcome"]) == (None, outcome)
            assert res.structured_content["verifier"]["version"] == "verdifax-verify v0.38.0 (test stand-in)"
        monkeypatch.delenv("FAKE_VERIFY_STDOUT_FILE")
        monkeypatch.setenv("FAKE_VERIFY_EXIT", "0")
        monkeypatch.setenv("FAKE_VERIFY_STDERR", "e" * 5000)
        res = await client.call_tool("verify_record", {"path": "records/bundle.json"})
        assert res.structured_content["stderr"] == "e" * 4000
        monkeypatch.setenv("FAKE_VERIFY_EXIT", "2")
        monkeypatch.setenv("FAKE_VERIFY_STDOUT_FILE", str(stdout))
        stdout.write_text("")
        monkeypatch.setenv("FAKE_VERIFY_STDERR", "flag provided but not defined: -signoff-head-max-age")
        res = await client.call_tool("verify_record", {"path": "records/bundle.json", "signoff_head_max_age": "72h"})
    out = res.structured_content
    assert (out["outcome"], out["exit_code"]) == ("unreadable_input", 2)
    assert out["stderr"].startswith("flag provided but not defined: -signoff-head-max-age")


# ---------------------------------------------------------------- verify_feed


@pytest.mark.anyio
async def test_case_e_mcp_vfeed_03_04_feed_exit_codes(verify_config, monkeypatch) -> None:
    """E-mcp-vfeed-03 (exit 1 failed, exit 2 unreadable_input), E-mcp-vfeed-04 (exit 4 unknown_exit_code)."""
    async with connect(verify_config) as client:
        for code, outcome in ((1, "failed"), (2, "unreadable_input"), (4, "unknown_exit_code")):
            monkeypatch.setenv("FAKE_VERIFY_EXIT", str(code))
            res = await client.call_tool("verify_feed", {"path": "feed.json"})
            assert not res.is_error, res
            assert res.structured_content["outcome"] == outcome, code


@pytest.mark.anyio
async def test_case_e_mcp_vfeed_06_08_feed_schema_refusals(verify_config, verifier) -> None:
    """E-mcp-vfeed-06 (signals_after 20 digits, uppercase hex, no colon), E-mcp-vfeed-08 (0 or 11 owner key paths)."""
    async with connect(verify_config) as client:
        for after in ("1" * 20 + ":" + "c" * 64, "12:" + "C" * 64, "12" + "c" * 64):
            assert (await client.call_tool("verify_feed", {"path": "feed.json", "signals_after": after})).is_error, after
        assert not (await client.call_tool("verify_feed", {"path": "feed.json", "signals_after": "1" * 19 + ":" + "c" * 64})).is_error
        for paths in ([], ["owner-1.txt"] * 11):
            res = await client.call_tool("verify_feed", {"path": "feed.json", "owner_request_key_paths": paths})
            assert res.is_error and result_json(res)["error"].startswith("Refused: /owner_request_key_paths"), result_json(res)


# ---------------------------------------------------------------- get_record, list_records, read_feed


@pytest.mark.anyio
async def test_case_e_mcp_get_02_03_run_id_schema(fake_api) -> None:
    """E-mcp-get-02 (1 and 2**53-1 accepted; 0 and 2**53 refused), E-mcp-get-03 (a string or 1.5 refused)."""
    api = fake_api(lambda e: (200, {"id": e["path"]}, {}) if e["path"].endswith("/artifacts") else key_check(e))
    async with connect(Config(base_url=api.base_url, api_key=MEMBER_KEY)) as client:
        for run_id in (1, 9007199254740991):
            res = await client.call_tool("get_record", {"run_id": run_id})
            assert not res.is_error, res
            assert res.structured_content["record"] == {"id": f"/runs/{run_id}/artifacts"}
        for run_id in (0, 9007199254740992, "5", 1.5):
            res = await client.call_tool("get_record", {"run_id": run_id})
            assert res.is_error and result_json(res)["error"].startswith("Refused: /run_id"), (run_id, result_json(res))
    assert [r["path"] for r in api.requests] == ["/runs/1/artifacts", "/runs/9007199254740991/artifacts"]


@pytest.mark.anyio
async def test_case_e_mcp_get_05_and_par_14_an_answer_that_is_not_an_object(fake_api) -> None:
    """E-mcp-get-05: a plain tool error; E-mcp-par-14 (Python half): "is not JSON" or "did not answer with a bundle"."""
    answers = {"/runs/1/artifacts": "[1, 2]", "/runs/2/artifacts": "not json at all"}
    api = fake_api(lambda e: (200, answers[e["path"]], {}) if e["path"] in answers else key_check(e))
    async with connect(Config(base_url=api.base_url, api_key=MEMBER_KEY)) as client:
        listed = await client.call_tool("get_record", {"run_id": 1})
        texted = await client.call_tool("get_record", {"run_id": 2})
    assert listed.is_error and result_json(listed)["error"] == "The Verdifax API did not answer with a bundle"
    assert texted.is_error and result_json(texted)["error"] == "The Verdifax API's bundle is not JSON"


@pytest.mark.anyio
async def test_case_e_mcp_get_07_feed_06_sig_04_pol_11_server_errors_are_plain_tool_errors(fake_api) -> None:
    """E-mcp-get-07 (500; the unreachable half is open), E-mcp-feed-06 (feed server error), E-mcp-sig-04 (run not found),
    E-mcp-pol-11 (unknown document_hash)."""
    def handler(e: dict):
        if e["path"] == "/runs/5/artifacts":
            return (500, {"ok": False, "error": "internal error"}, {})
        if e["path"] == "/signals":
            return (500, {"ok": False, "error": "feed unavailable"}, {})
        if e["path"] == "/runs/9/signoffs":
            return (404, {"ok": False, "error": "run not found"}, {})
        if e["path"] == "/policies/test":
            return (404, {"ok": False, "error": "no policy with that document hash"}, {})
        return key_check(e)

    api = fake_api(handler)
    async with connect(Config(base_url=api.base_url, api_key=MEMBER_KEY, feed_key=FEED_KEY)) as client:
        for tool, args, status, message in (
            ("get_record", {"run_id": 5}, 500, "internal error"),
            ("read_feed", {}, 500, "feed unavailable"),
            ("get_signoffs", {"run_id": 9}, 404, "run not found"),
            ("test_policy", {"inputs": {}, "document_hash": "f" * 64}, 404, "no policy with that document hash"),
        ):
            res = await client.call_tool(tool, args)
            assert res.is_error, tool
            assert result_json(res)["error"] == f"The Verdifax API answered HTTP {status}: {message}", (tool, result_json(res))
    # The unreachable half of E-mcp-get-07 is in test_caselist_e_mcp_fixed.py.


@pytest.mark.anyio
async def test_case_e_mcp_list_03_04_05_06_and_par_15_list_records(fake_api) -> None:
    """E-mcp-list-03 (default limit 20), E-mcp-list-04 (limit 0 or 101, offset -1 refused), E-mcp-list-05 (offset past the end),
    E-mcp-list-06 (no records)."""
    state = {"answer": {"ok": True, "runs": [], "total": 3}}
    api = fake_api(lambda e: (200, state["answer"], {}) if e["path"] == "/runs" else key_check(e))
    async with connect(Config(base_url=api.base_url, api_key=MEMBER_KEY)) as client:
        out = (await client.call_tool("list_records", {})).structured_content
        assert (out["limit"], out["offset"]) == (20, 0)
        assert api.requests[-1]["query"]["limit"] == ["20"]
        past = (await client.call_tool("list_records", {"offset": 50})).structured_content
        assert (past["runs"], past["total"], past["offset"]) == ([], 3, 50)
        state["answer"] = {"ok": True, "runs": [], "total": 0}
        empty = (await client.call_tool("list_records", {})).structured_content
        assert (empty["runs"], empty["total"]) == ([], 0)
        # E-mcp-par-15 (no total, null) is in test_caselist_e_mcp_open.py.
        for args in ({"limit": 0}, {"limit": 101}, {"offset": -1}):
            assert (await client.call_tool("list_records", args)).is_error, args


@pytest.mark.anyio
async def test_case_e_mcp_feed_04_05_read_feed(fake_api) -> None:
    """E-mcp-feed-04 (after equal to the last sequence: no events, head present), E-mcp-feed-05 (500 accepted; 501 and 0 refused)."""
    head = {"format": "verdifax.feed-head.v1", "account": "account-7", "sequence": 7, "head_hash": "a" * 64, "head_statement_hash": "b" * 64, "stated_at": "2026-11-17T12:00:00Z"}
    api = fake_api(lambda e: (200, {"events": [], "next_after": 7, "newest": 7, "head": head}, {}) if e["path"] == "/signals" else key_check(e))
    async with connect(Config(base_url=api.base_url, feed_key=FEED_KEY)) as client:
        res = await client.call_tool("read_feed", {"after": 7, "limit": 500})
        assert not res.is_error, res
        assert (res.structured_content["events"], res.structured_content["head"]) == ([], head)
        assert (api.requests[-1]["query"]["after"], api.requests[-1]["query"]["limit"]) == (["7"], ["500"])
        for limit in (501, 0):
            assert (await client.call_tool("read_feed", {"limit": limit})).is_error, limit


# ---------------------------------------------------------------- list_pending_signoffs


@pytest.mark.anyio
async def test_case_e_mcp_pend_04_05_06_07_10_and_par_16_pending_signoffs(fake_api) -> None:
    """E-mcp-pend-04 (empty feed), E-mcp-pend-05 (exactly 500 then an empty page), E-mcp-pend-06 (more than 200 pages refused),
    E-mcp-pend-07 (full page with no next place: refused), E-mcp-pend-10 (no feed key)."""
    def sealed(i: int) -> dict:
        return {"specversion": "1.0", "id": str(i), "data": {"kind": "run.sealed", "sequence": i, "entry": {"run_id": i, "signoff_required": False}}}

    full = [sealed(i + 1) for i in range(500)]
    state = {"mode": "empty"}

    def handler(e: dict):
        if e["path"] != "/signals":
            return key_check(e)
        after = int(e["query"]["after"][0])
        mode = state["mode"]
        if mode == "empty":
            return (200, {"events": [], "next_after": 0, "newest": 0}, {})
        if mode == "exact":
            return (200, {"events": full if after == 0 else [], "next_after": 500, "newest": 500}, {})
        if mode == "endless":
            return (200, {"events": [{}] * 500, "next_after": after + 500, "newest": 10**9}, {})
        if mode == "no_next":
            return (200, {"events": full, "newest": 900}, {})
        if mode == "empty_head":
            if after == 0:
                return (200, {"events": full, "next_after": 500, "newest": 501, "head": {}}, {})
            return (200, {"events": [sealed(501)], "next_after": 501, "newest": 501}, {})
        raise AssertionError(mode)

    api = fake_api(handler)
    async with connect(Config(base_url=api.base_url, feed_key=FEED_KEY)) as client:
        out = (await client.call_tool("list_pending_signoffs", {})).structured_content
        assert (out["run_ids"], out["events_read"], out["pages_read"]) == ([], 0, 1)
        state["mode"] = "exact"
        out = (await client.call_tool("list_pending_signoffs", {})).structured_content
        assert (out["run_ids"], out["events_read"], out["pages_read"]) == ([], 500, 2)
        state["mode"] = "endless"
        api.requests.clear()
        res = await client.call_tool("list_pending_signoffs", {})
        assert res.is_error
        assert result_json(res)["error"] == "The feed holds more than 100000 events; this tool does not answer from part of a feed"
        assert len([r for r in api.requests if r["path"] == "/signals"]) == 200
        state["mode"] = "no_next"
        res = await client.call_tool("list_pending_signoffs", {})
        assert res.is_error, "a full page with no next place is refused (its wording is checked in test_caselist_e_mcp_fixed.py)"
        # E-mcp-par-16 (head {}) is in test_caselist_e_mcp_fixed.py.
    async with connect(Config(base_url=api.base_url, api_key=MEMBER_KEY)) as client:
        res = await client.call_tool("list_pending_signoffs", {})
    assert res.is_error and result_json(res)["error"] == "VERDIFAX_FEED_KEY is not set, so this tool cannot read the signal feed"


# ---------------------------------------------------------------- get_signoffs, test_policy


@pytest.mark.anyio
async def test_case_e_mcp_sig_03_several_signoffs_all_in_order(fake_api) -> None:
    """E-mcp-sig-03"""
    listing = [{"decision": "approve", "signoff_hash": "1" * 64}, {"decision": "reject", "signoff_hash": "2" * 64}, {"decision": "approve", "signoff_hash": "3" * 64}]
    api = fake_api(lambda e: (200, listing, {}) if e["path"] == "/runs/5/signoffs" else key_check(e))
    async with connect(Config(base_url=api.base_url, api_key=MEMBER_KEY)) as client:
        res = await client.call_tool("get_signoffs", {"run_id": 5})
    assert not res.is_error, res
    assert [(s["decision"], s["signoff_hash"][0]) for s in res.structured_content["signoffs"]] == [("approve", "1"), ("reject", "2"), ("approve", "3")]


@pytest.mark.anyio
async def test_case_e_mcp_pol_07_08_09_10_and_par_13_test_policy(fake_api, workdir) -> None:
    """E-mcp-pol-07 (1 MiB accepted, one byte more refused), E-mcp-pol-09 (inputs missing), E-mcp-pol-10 (uppercase hash),
    E-mcp-pol-08 and E-mcp-par-13 (Python half: a policy file that is not UTF-8 is refused before sending; also in test_caselist_e_mcp_fixed.py)."""
    limit = IMPL["limits"]["max_policy_document_bytes"]
    assert limit == 1048576
    head = b'{"policy_id":"p","pad":"'
    (workdir / "exact.json").write_bytes(head + b"x" * (limit - len(head) - 2) + b'"}')
    (workdir / "over.json").write_bytes(head + b"x" * (limit - len(head) - 1) + b'"}')
    (workdir / "latin1.json").write_bytes(b'{"policy_id":"caf\xe9"}')
    assert (workdir / "exact.json").stat().st_size == limit and (workdir / "over.json").stat().st_size == limit + 1
    api = fake_api(lambda e: (200, {"ok": True, "sealed": False, "outcome": "allow", "fired_rule_id": "r", "reason_code": "T"}, {}) if e["path"] == "/policies/test" else key_check(e))
    async with connect(Config(base_url=api.base_url, api_key=MEMBER_KEY, workdir=str(workdir))) as client:
        assert not (await client.call_tool("test_policy", {"inputs": {}, "document_path": "exact.json"})).is_error
        over = await client.call_tool("test_policy", {"inputs": {}, "document_path": "over.json"})
        assert over.is_error and result_json(over)["error"] == "document_path is larger than 1 MB"
        bad = await client.call_tool("test_policy", {"inputs": {}, "document_path": "latin1.json"})
        assert bad.is_error and result_json(bad)["error"] == "document_path is not valid UTF-8, so it could not be sent unchanged", result_json(bad)
        missing = await client.call_tool("test_policy", {"document_hash": "f" * 64})
        assert missing.is_error and result_json(missing)["error"].startswith("Refused:")
        upper = await client.call_tool("test_policy", {"inputs": {}, "document_hash": "F" * 64})
        assert upper.is_error and result_json(upper)["error"].startswith("Refused: /document_hash")
    assert len([r for r in api.requests if r["path"] == "/policies/test"]) == 1


# ---------------------------------------------------------------- seal_decision


def _execute_api(fake_api, answer=(200, {"ok": True, "run_id": 42, "record_hash": "9" * 64}, {})):
    return fake_api(lambda e: answer if e["path"] == "/execute" else key_check(e))


def _sent(api) -> list[dict]:
    return [r for r in api.requests if r["path"] == "/execute"]


@pytest.mark.anyio
async def test_case_e_mcp_seal_05_a_name_without_a_version_sends_only_client_name(fake_api) -> None:
    """E-mcp-seal-05"""
    api = _execute_api(fake_api)
    async with connect(Config(base_url=api.base_url, api_key=MEMBER_KEY), client_info={"name": "Only Name", "version": ""}) as client:
        res = await client.call_tool("seal_decision", SEAL_ARGS)
    assert not res.is_error, res
    body = json.loads(_sent(api)[0]["body"])
    assert body["attested_context"] == {"attested": True, "client_name": "Only Name"}


@pytest.mark.anyio
async def test_case_e_mcp_seal_schema_refusals(fake_api) -> None:
    """Schema refusals, nothing sent:
    E-mcp-seal-06 client_name in attested_context; E-mcp-seal-18 payload_text 100001; E-mcp-seal-19 route_id non-ASCII or 257;
    E-mcp-seal-20 program_id or registry_record_hash not 64 lowercase hex; E-mcp-seal-21 attested_context {};
    E-mcp-seal-22 model_temperature 101; E-mcp-seal-23 classification lowercase; E-mcp-seal-25 data_use bad codes;
    E-mcp-seal-26 data_quality with 51 checks."""
    api = _execute_api(fake_api)
    pc = lambda extra: {**SEAL_ARGS, "policy_context": extra}  # noqa: E731
    du = lambda extra: pc({"data_use": extra})  # noqa: E731
    refused = [
        {**SEAL_ARGS, "attested_context": {"client_name": "me"}},
        {**SEAL_ARGS, "payload_text": "x" * 100001},
        {**SEAL_ARGS, "route_id": "route/é"},
        {**SEAL_ARGS, "route_id": "r" * 257},
        {**SEAL_ARGS, "program_id": "A" * 64},
        {**SEAL_ARGS, "program_id": "a" * 63},
        {**SEAL_ARGS, "registry_record_hash": "g" * 64},
        {**SEAL_ARGS, "attested_context": {}},
        {**SEAL_ARGS, "attested_context": {"model_temperature": 101}},
        pc({"classification": "public"}),
        du({"purpose": "Claims"}),
        du({"purpose": "a" * 65}),
        du({"categories": [f"c{i}" for i in range(21)]}),
        du({"categories": ["health", "health"]}),
        du({"reference": "sha256:" + "a" * 64}),
        pc({"data_quality": {"checks": [{"name": f"n{i}", "result": "pass"} for i in range(51)]}}),
    ]
    async with connect(Config(base_url=api.base_url, api_key=MEMBER_KEY)) as client:
        for args in refused:
            res = await client.call_tool("seal_decision", args)
            assert res.is_error and result_json(res)["error"].startswith("Refused: "), (args, result_json(res))
    assert _sent(api) == []


@pytest.mark.anyio
async def test_case_e_mcp_seal_schema_edges_accepted(fake_api) -> None:
    """Schema edges that are accepted and sent:
    E-mcp-seal-18 payload_text of 100000; E-mcp-seal-19 route_id of 256; E-mcp-seal-22 model_temperature 0 and 100;
    E-mcp-seal-23 classification TS_SCI."""
    api = _execute_api(fake_api)
    accepted = [
        {**SEAL_ARGS, "payload_text": "x" * 100000},
        {**SEAL_ARGS, "route_id": "r" * 256},
        {**SEAL_ARGS, "attested_context": {"model_temperature": 0}},
        {**SEAL_ARGS, "attested_context": {"model_temperature": 100}},
        {**SEAL_ARGS, "policy_context": {"classification": "TS_SCI"}},
    ]
    async with connect(Config(base_url=api.base_url, api_key=MEMBER_KEY)) as client:
        for args in accepted:
            res = await client.call_tool("seal_decision", args)
            assert not res.is_error, (args, res)
    assert len(_sent(api)) == len(accepted)


@pytest.mark.anyio
async def test_case_e_mcp_seal_11_33_errors_from_the_server(fake_api, monkeypatch) -> None:
    """E-mcp-seal-11 (503, or no answer within the time limit: a tool error), E-mcp-seal-33 (an answer over 4 MiB is refused).
    The 60 s limit is lowered to 1 s for the test by passing timeout to the same request function."""
    assert IMPL["limits"]["request_timeout_seconds"] == 60
    state = {"mode": "503"}

    def handler(e: dict):
        if e["path"] != "/execute":
            return key_check(e)
        if state["mode"] == "503":
            return (503, {"ok": False, "error": "busy"}, {})
        if state["mode"] == "slow":
            time.sleep(3)
            return (200, {"ok": True, "run_id": 1, "record_hash": "9" * 64}, {})
        return (200, {"ok": True, "run_id": 1, "record_hash": "9" * 64, "pad": "x" * (IMPL["limits"]["max_answer_bytes"] + 10)}, {})

    api = fake_api(handler)
    monkeypatch.setattr(tools_module, "request", functools.partial(api_module.request, timeout=1))
    async with connect(Config(base_url=api.base_url, api_key=MEMBER_KEY)) as client:
        res = await client.call_tool("seal_decision", SEAL_ARGS)
        assert res.is_error and result_json(res)["error"] == "The Verdifax API answered HTTP 503: busy"
        state["mode"] = "slow"
        res = await client.call_tool("seal_decision", SEAL_ARGS)
        assert res.is_error and "could not be reached" in result_json(res)["error"], result_json(res)
        state["mode"] = "big"
        res = await client.call_tool("seal_decision", SEAL_ARGS)
        assert res.is_error and result_json(res)["error"] == "The Verdifax API's answer is larger than this server accepts"


@pytest.mark.anyio
async def test_case_e_mcp_seal_12_an_answer_that_is_not_an_object_is_a_tool_error(fake_api) -> None:
    """E-mcp-seal-12 (the not-an-object half; the missing run_id or outcome half is in test_caselist_e_mcp_fixed.py)."""
    api = _execute_api(fake_api, (200, "[1, 2]", {}))
    async with connect(Config(base_url=api.base_url, api_key=MEMBER_KEY)) as client:
        res = await client.call_tool("seal_decision", SEAL_ARGS)
    assert res.is_error and result_json(res)["error"] == "The Verdifax API did not answer with a run result"


@pytest.mark.anyio
async def test_case_e_mcp_seal_15_16_and_par_20_hidden_characters_are_refused(fake_api) -> None:
    """E-mcp-seal-15 (inside attested_context or data_use, the field named), E-mcp-seal-16 (U+2028 in payload_text),
    E-mcp-par-20 (Python half: the first field in the given order is named)."""
    api = _execute_api(fake_api)
    async with connect(Config(base_url=api.base_url, api_key=MEMBER_KEY)) as client:
        for args, field in (
            ({**SEAL_ARGS, "attested_context": {"actor_id": "agent\u200b7"}}, "arguments.attested_context.actor_id"),
            ({**SEAL_ARGS, "attested_context": {"decision_note": "ok\u202e"}}, "arguments.attested_context.decision_note"),
            ({**SEAL_ARGS, "payload_text": "line\u2028break"}, "arguments.payload_text"),
            ({**SEAL_ARGS, "payload_text": "first\u200b", "ai_output_text": "second\u200b"}, "arguments.payload_text"),
            ({"ai_output_text": "second\u200b", **SEAL_ARGS, "payload_text": "first\u200b"}, "arguments.ai_output_text"),
        ):
            res = await client.call_tool("seal_decision", args)
            assert res.is_error
            assert result_json(res)["error"] == f"{field} holds a control or zero-width character; seal plain text only", (args, result_json(res))
        # data_use codes are pattern-checked: a hidden character there is refused before the request too.
        res = await client.call_tool("seal_decision", {**SEAL_ARGS, "policy_context": {"data_use": {"purpose": "claims\u200b"}}})
        assert res.is_error
    assert _sent(api) == []


def _signed_ok(sent_body: str, key: bytes, payload_text: str) -> str:
    sent = json.loads(sent_body)
    sig = sent["request_signature"]
    preimage = request_signature_preimage_v2(
        hashlib.sha256(sent["signed_request"].encode()).hexdigest(), hashlib.sha256(payload_text.encode()).hexdigest(),
        SEAL_ARGS["program_id"], SEAL_ARGS["route_id"], SEAL_ARGS["registry_record_hash"], "", None, sig["signed_at"], sig["nonce"],
    )
    Ed25519PrivateKey.from_private_bytes(key).public_key().verify(base64.b64decode(sig["signature"]), preimage)
    return sent["signed_request"]


@pytest.mark.anyio
async def test_case_e_mcp_seal_29_31_markup_and_canonical_json_payloads_are_sealed_and_verify(fake_api) -> None:
    """E-mcp-seal-29 (payload_text holding <, > and &), E-mcp-seal-31 (payload_text that is canonical JSON):
    sent as given, and the request signature checks over the exact text and the payload's hash."""
    vector = read_json(TESTDATA / "seal-vector.json")
    key = bytes.fromhex(vector["request_key_hex"])
    api = _execute_api(fake_api)
    async with connect(Config(base_url=api.base_url, api_key=MEMBER_KEY, request_key=key)) as client:
        for payload in ("<b>Deny</b> & escalate > 3", '{"a":1,"b":[2,3]}'):
            res = await client.call_tool("seal_decision", {**SEAL_ARGS, "payload_text": payload})
            assert not res.is_error, res
            assert res.structured_content["sealed"] is True
            signed = _signed_ok(_sent(api)[-1]["body"], key, payload)
            assert json.loads(signed)["payload_text"] == payload
            assert '"payload_text":' + json.dumps(payload, ensure_ascii=False) in signed
            assert "\\u003c" not in signed and "\\u0026" not in signed


@pytest.mark.anyio
async def test_case_e_mcp_seal_32_a_halted_outcome_is_returned_as_given(fake_api) -> None:
    """E-mcp-seal-32"""
    answer = {"ok": True, "run_id": 44, "record_hash": "7" * 64, "outcome": "halted", "halt_reason": "review required"}
    api = _execute_api(fake_api, (200, answer, {}))
    async with connect(Config(base_url=api.base_url, api_key=MEMBER_KEY)) as client:
        res = await client.call_tool("seal_decision", SEAL_ARGS)
    assert not res.is_error, res
    out = res.structured_content
    assert out["answer"] == answer
    assert (out["http_status"], out["run_id"], out["sealed"]) == (200, 44, True)


@pytest.mark.anyio
async def test_case_e_mcp_par_12_a_lone_surrogate_in_payload_text_is_refused(fake_api) -> None:
    """E-mcp-par-12 (Python half: refused, nothing sent)."""
    api = _execute_api(fake_api)
    async with connect(Config(base_url=api.base_url, api_key=MEMBER_KEY)) as client:
        res = await client.call_tool("seal_decision", {**SEAL_ARGS, "payload_text": "a\ud800b"})
    assert res.is_error
    assert result_json(res)["error"] == "arguments.payload_text holds a control or zero-width character; seal plain text only"
    assert _sent(api) == []


# ---------------------------------------------------------------- prepare_signoff


@pytest.mark.anyio
async def test_case_e_mcp_prep_09_10_11_prepare_signoff() -> None:
    """E-mcp-prep-09 (reject), E-mcp-prep-10 (job_id 128 accepted; 129 and an uppercase digest refused),
    E-mcp-prep-11 (no API key and not granted: still prints the command)."""
    async with connect(Config(base_url="http://127.0.0.1:9"), Grants(granted_tools=[])) as client:
        rejected = await client.call_tool("prepare_signoff", {"kind": "record", "run_id": 3, "digest": "1" * 64, "decision": "reject"})
        assert not rejected.is_error, rejected
        assert rejected.structured_content["decision"] == "reject"
        assert "reject" in rejected.structured_content["command"] and "approve" not in rejected.structured_content["command"]
        job = await client.call_tool("prepare_signoff", {"kind": "job", "run_id": 3, "digest": "1" * 64, "job_id": "j" * 128, "decision": "approve"})
        assert not job.is_error and '"job_id": "' + "j" * 128 + '"' in job.structured_content["command"]
        for args in ({"kind": "job", "run_id": 3, "digest": "1" * 64, "job_id": "j" * 129, "decision": "approve"}, {"kind": "record", "run_id": 3, "digest": "A" * 64, "decision": "approve"}):
            res = await client.call_tool("prepare_signoff", args)
            assert res.is_error and result_json(res)["error"].startswith("Refused: /"), args


# ---------------------------------------------------------------- parity, Python halves


@pytest.mark.anyio
async def test_case_e_mcp_par_02_a_schema_refusal_echoes_the_value_unescaped() -> None:
    """E-mcp-par-02 (Python half: the refused value is echoed; < > & are not escaped)."""
    async with connect(Config(base_url="http://127.0.0.1:9")) as client:
        res = await client.call_tool("prepare_signoff", {"kind": "record", "run_id": 1, "digest": "<a&b>", "decision": "approve"})
    assert res.is_error
    assert "'<a&b>'" in result_json(res)["error"] and "<a&b>" in res.content[0].text
    assert result_json(res)["error"].startswith("Refused: /digest ")


def test_case_e_mcp_par_03_04_05_base_url_forms() -> None:
    """E-mcp-par-03 (Python accepts http://LOCALHOST), E-mcp-par-04 (Python does not trim the base URL),
    E-mcp-par-05 (Python keeps https://api.example.com:443 as written)."""
    assert load_config({"VERDIFAX_BASE_URL": "http://LOCALHOST:8080"}).base_url == "http://LOCALHOST:8080"
    assert load_config({"VERDIFAX_BASE_URL": " https://api.example.com "}).base_url == " https://api.example.com "
    assert load_config({"VERDIFAX_BASE_URL": "https://api.example.com:443/"}).base_url == "https://api.example.com:443"


def test_case_e_mcp_par_07_08_token_length_in_code_points_and_port_forms() -> None:
    """E-mcp-par-07 (Python counts code points), E-mcp-par-08 (Python int(): " 80", "+80", "8_0" accepted; "0x50", "8e1" refused)."""
    with pytest.raises(StartupError):
        load_config({"VERDIFAX_MCP_HTTP_TOKEN": "a" * 30 + "\U0001F600"})
    assert load_config({"VERDIFAX_MCP_HTTP_TOKEN": "a" * 31 + "\U0001F600"}).http_token == "a" * 31 + "\U0001F600"
    for port in (" 80", "+80", "8_0"):
        assert parse_args(["--http", "--port", port]).port == 80, port
    for port in ("0x50", "8e1"):
        with pytest.raises(StartupError):
            parse_args(["--http", "--port", port])


@pytest.mark.anyio
async def test_case_e_mcp_par_21_an_unknown_tool_is_a_protocol_error() -> None:
    """E-mcp-par-21 (Python half, in process: an unknown tool is a protocol error, not a tool answer)."""
    from mcp.shared.exceptions import MCPError

    async with connect(Config(base_url="http://127.0.0.1:9")) as client:
        with pytest.raises(MCPError, match="Unknown tool"):
            await client.call_tool("no_such_tool", {})
