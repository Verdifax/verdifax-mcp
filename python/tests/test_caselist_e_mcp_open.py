"""Case list E, MCP connector rows, Python server (group e_mcp): the case
that was open, E-mcp-par-15, now gives the case list's right answer and runs
with the suite. No production call."""

import pytest

from conftest import MEMBER_KEY, connect, key_check
from verdifax_mcp.config import Config


@pytest.mark.anyio
async def test_case_e_mcp_par_15_python_reports_null_for_a_missing_total(fake_api) -> None:
    """E-mcp-par-15 (Python half): list_records answer without total gives null."""
    api = fake_api(lambda e: (200, {"ok": True, "runs": []}, {}) if e["path"] == "/runs" else key_check(e))
    async with connect(Config(base_url=api.base_url, api_key=MEMBER_KEY)) as client:
        res = await client.call_tool("list_records", {})
    assert res.structured_content["total"] is None, res.structured_content["total"]
