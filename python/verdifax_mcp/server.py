"""The MCP server.

tools/list serves the contract's tools exactly; tools/call checks the
arguments against the contract's input schema, applies the key's reported
grants, runs the handler, cleans and redacts the answer, and checks it
against the contract's output schema before it is sent.
"""

import functools
import json
import re
from dataclasses import dataclass, field
from typing import Any, Optional

import jsonschema
import mcp_types as types
from mcp.server.lowlevel import Server
from mcp.shared.exceptions import MCPError

from .clean import Redactor
from .config import Config, secrets_of
from .contract import CONTRACT, IMPL, TOOLS, tool_definition
from .errors import ToolError
from .tools import HANDLERS, Runtime


@functools.lru_cache(maxsize=None)
def ecma_pattern(pattern: str) -> "re.Pattern[str]":
    """The contract's pattern compiled with ECMA-262 meaning, as JSON Schema
    defines it and as the Go and TypeScript servers check it. Python's $
    also matches before a final line feed, so "abc\\n" would pass
    "^[a-z]+$"; each $ outside a character class becomes \\Z, which
    matches only at the very end."""
    out, i, in_class = [], 0, False
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\":
            out.append(pattern[i : i + 2])
            i += 2
            continue
        if ch == "[":
            in_class = True
        elif ch == "]":
            in_class = False
        out.append("\\Z" if ch == "$" and not in_class else ch)
        i += 1
    return re.compile("".join(out))


def _pattern(validator: Any, pattern: str, instance: Any, schema: Any) -> Any:
    if validator.is_type(instance, "string") and not ecma_pattern(pattern).search(instance):
        yield jsonschema.ValidationError(f"{instance!r} does not match {pattern!r}")


_Validator = jsonschema.validators.extend(jsonschema.Draft202012Validator, {"pattern": _pattern})
_INPUT = {t["name"]: _Validator(t["inputSchema"]) for t in TOOLS}
_OUTPUT = {t["name"]: _Validator(t["outputSchema"]) for t in TOOLS}
_LISTED = [types.Tool.model_validate(t) for t in TOOLS]


@dataclass
class Grants:
    """The tools the server reported this member key may use, or None."""

    granted_tools: Optional[list[str]] = field(default=None)


def instructions_for(grants: Grants) -> str:
    server = CONTRACT["server"]
    if grants.granted_tools is None:
        line = server["grants_line_none"]
    else:
        line = server["grants_line_reported"].replace("{tools}", ", ".join(grants.granted_tools) if grants.granted_tools else "none")
    return f"{server['instructions']} {line}"


def _describe(error: Optional[jsonschema.ValidationError]) -> str:
    if error is None:
        return "the arguments do not match the tool's input schema"
    where = "/" + "/".join(str(p) for p in error.absolute_path) if error.absolute_path else "the arguments"
    return f"{where} {error.message}"


def create_server(config: Config, grants: Grants) -> Server:
    redactor = Redactor(secrets_of(config))

    def failure(message: str) -> types.CallToolResult:
        text = json.dumps({"error": redactor.text(message)}, ensure_ascii=False)
        return types.CallToolResult(content=[types.TextContent(type="text", text=text)], is_error=True)

    async def list_tools(ctx: Any, params: Any) -> types.ListToolsResult:
        return types.ListToolsResult(tools=list(_LISTED))

    async def call_tool(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
        name = params.name
        if tool_definition(name) is None or name not in HANDLERS:
            raise MCPError(code=types.INVALID_PARAMS, message=f"Unknown tool: {redactor.text(str(name))}")
        args = dict(params.arguments or {})
        error = next(iter(_INPUT[name].iter_errors(args)), None)
        if error is not None:
            return failure(f"Refused: {_describe(error)}")
        if IMPL["uses"][name] == "api_key" and grants.granted_tools is not None and name not in grants.granted_tools:
            return failure(f"Refused: the Verdifax server reports that this key's owner did not grant {name}")

        def client_info() -> Optional[dict[str, Any]]:
            client_params = ctx.session.client_params
            if client_params is None or client_params.client_info is None:
                return None
            return {"name": client_params.client_info.name, "version": client_params.client_info.version}

        try:
            answer = redactor.value(await HANDLERS[name](args, Runtime(config=config, client_info=client_info)))
        except ToolError as err:
            return failure(str(err))
        except Exception as err:  # noqa: BLE001 - every failure becomes a plain, redacted tool error
            return failure(f"The tool failed: {err}")
        out_error = next(iter(_OUTPUT[name].iter_errors(answer)), None)
        if out_error is not None:
            return failure(f"This server built an answer its contract does not allow: {_describe(out_error)}")
        text = json.dumps(answer, ensure_ascii=False)
        return types.CallToolResult(content=[types.TextContent(type="text", text=text)], structured_content=answer)

    return Server(
        CONTRACT["server"]["name"],
        version=CONTRACT["server"]["version"],
        title=CONTRACT["server"]["title"],
        instructions=instructions_for(grants),
        on_list_tools=list_tools,
        on_call_tool=call_tool,
    )
