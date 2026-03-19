#!/usr/bin/env python3
"""Smoke test the local MCP server by listing tools or calling one tool."""

from __future__ import annotations

import argparse
import json
import re
import sys
from typing import Any

import httpx

DEFAULT_MCP_URL = "http://localhost:8765/mcp"


def parse_args() -> argparse.Namespace:
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--mcp-url",
        default=DEFAULT_MCP_URL,
        help=f"MCP server URL (default: {DEFAULT_MCP_URL})",
    )
    parser.add_argument(
        "--list-tools",
        action="store_true",
        help="List available tools and exit.",
    )
    parser.add_argument(
        "--tool",
        help="Call a specific MCP tool by name.",
    )
    parser.add_argument(
        "--arg",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Tool argument. Repeat for multiple arguments.",
    )
    return parser.parse_args()


def parse_json_or_sse(text: str) -> dict[str, Any] | None:
    """Parse either JSON or an SSE response body."""
    body = text.strip()
    if not body:
        return None

    try:
        return json.loads(body)
    except json.JSONDecodeError:
        pass

    data_match = re.search(r"data:\s*({.*})", body, re.DOTALL)
    if not data_match:
        return None

    try:
        return json.loads(data_match.group(1))
    except json.JSONDecodeError:
        return None


def parse_tool_args(raw_args: list[str]) -> dict[str, Any]:
    """Parse repeated KEY=VALUE pairs, decoding JSON values when possible."""
    parsed: dict[str, Any] = {}
    for item in raw_args:
        if "=" not in item:
            raise ValueError(f"Invalid --arg '{item}'. Expected KEY=VALUE.")

        key, value = item.split("=", 1)
        key = key.strip()
        if not key:
            raise ValueError(f"Invalid --arg '{item}'. Key cannot be empty.")

        value = value.strip()
        try:
            parsed[key] = json.loads(value)
        except json.JSONDecodeError:
            parsed[key] = value
    return parsed


def post_mcp(
    client: httpx.Client,
    mcp_url: str,
    payload: dict[str, Any],
    session_id: str | None = None,
    timeout: float = 30.0,
) -> tuple[dict[str, Any] | None, httpx.Response]:
    """POST one MCP request and parse the response."""
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    if session_id:
        headers["mcp-session-id"] = session_id

    response = client.post(mcp_url, json=payload, headers=headers, timeout=timeout)
    response.raise_for_status()
    return parse_json_or_sse(response.text), response


def initialize_session(client: httpx.Client, mcp_url: str) -> str:
    """Initialize an MCP session and return the server-provided session ID."""
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "local_mcp_smoke_test", "version": "1.0.0"},
        },
    }

    result, response = post_mcp(client, mcp_url, payload)
    session_id = response.headers.get("mcp-session-id")
    if not session_id:
        raise RuntimeError(
            f"Server did not return mcp-session-id. Parsed response: {json.dumps(result, indent=2)}"
        )

    notification_payload = {"jsonrpc": "2.0", "method": "notifications/initialized"}
    try:
        post_mcp(client, mcp_url, notification_payload, session_id=session_id, timeout=10.0)
    except Exception:
        # Some servers respond with empty bodies or ignore the notification.
        pass

    print(f"Initialized MCP session: {session_id}")
    return session_id


def list_tools(client: httpx.Client, mcp_url: str, session_id: str) -> int:
    """List the available tools."""
    payload = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
    result, _ = post_mcp(client, mcp_url, payload, session_id=session_id, timeout=10.0)

    if not result or "result" not in result:
        print("Failed to list tools.")
        if result is not None:
            print(json.dumps(result, indent=2))
        return 1

    tools = result["result"].get("tools", [])
    print(f"Found {len(tools)} tools:")
    for tool in tools:
        print(f"  - {tool.get('name', '<missing-name>')}")
    return 0


def call_tool(
    client: httpx.Client,
    mcp_url: str,
    session_id: str,
    tool_name: str,
    arguments: dict[str, Any],
) -> int:
    """Call one MCP tool and print the response."""
    payload = {
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": arguments},
    }
    result, _ = post_mcp(client, mcp_url, payload, session_id=session_id, timeout=1800.0)

    if result is None:
        print("Tool call returned an empty response.")
        return 1

    print(json.dumps(result, indent=2))
    return 0 if "result" in result else 1


def main() -> int:
    """Entry point."""
    args = parse_args()
    try:
        tool_args = parse_tool_args(args.arg)
    except ValueError as exc:
        print(exc)
        return 2

    if not args.list_tools and not args.tool:
        args.list_tools = True

    try:
        with httpx.Client() as client:
            session_id = initialize_session(client, args.mcp_url)

            if args.list_tools:
                status = list_tools(client, args.mcp_url, session_id)
                if status != 0 or not args.tool:
                    return status

            return call_tool(client, args.mcp_url, session_id, args.tool, tool_args)
    except httpx.ConnectError as exc:
        print(f"Could not connect to MCP server at {args.mcp_url}: {exc}")
        print("Start the environment first with: uv run hud dev --port 8765")
        return 1
    except httpx.HTTPStatusError as exc:
        print(f"MCP request failed: {exc}")
        if exc.response.text:
            print(exc.response.text)
        return 1
    except KeyboardInterrupt:
        print("\nInterrupted.")
        return 130
    except Exception as exc:
        print(f"Fatal error: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
