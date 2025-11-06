#!/usr/bin/env python3
"""
Test the run_unit_tests MCP tool directly via HTTP.

This script calls the MCP tool from outside the container to verify:
1. The smart test runner works via MCP
2. The test impact analysis functions correctly
3. Results are properly returned via MCP protocol

Usage:
    python test_mcp_unit_tests.py
"""

import requests
import json
import time
import sys
import uuid
import re


def parse_sse_response(response_text: str):
    """
    Parse Server-Sent Events (SSE) response format.

    SSE format:
        event: message
        data: {json_payload}

    Args:
        response_text: Raw SSE response text

    Returns:
        Parsed JSON data, or None if parsing fails
    """
    # SSE responses have "data: " prefix before JSON
    data_match = re.search(r'data:\s*({.*})', response_text, re.DOTALL)
    if data_match:
        try:
            return json.loads(data_match.group(1))
        except json.JSONDecodeError as e:
            print(f"ERROR parsing JSON from SSE data: {e}")
            return None
    else:
        print("ERROR: Could not find 'data:' field in SSE response")
        return None


def initialize_mcp_session(mcp_url: str = "http://localhost:8765/mcp"):
    """
    Initialize an MCP session and get a session ID.

    Args:
        mcp_url: URL of the MCP server

    Returns:
        Session ID string, or None if initialization failed
    """
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {
                "name": "test_mcp_unit_tests",
                "version": "1.0.0"
            }
        }
    }

    # Don't send session ID in the initialize request - server will create one
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream"
    }

    try:
        response = requests.post(mcp_url, json=payload, headers=headers, timeout=10)
        print(f"Response status: {response.status_code}")
        print(f"Response headers: {dict(response.headers)}")
        print(f"Response text (first 500 chars): {response.text[:500]}")

        response.raise_for_status()

        # Check if response is JSON
        if not response.text.strip():
            print("ERROR: Empty response from server")
            return None

        # Parse SSE response
        result = parse_sse_response(response.text)
        if result is None:
            print("Failed to parse SSE response")
            return None

        # The server returns its own session ID in the response header
        server_session_id = response.headers.get('mcp-session-id')
        if server_session_id:
            print(f"✓ MCP session initialized: {server_session_id} (server-provided)")

            # Send notifications/initialized as required by MCP protocol
            notification_payload = {
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }
            notification_headers = {
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                "mcp-session-id": server_session_id
            }
            try:
                notif_response = requests.post(mcp_url, json=notification_payload, headers=notification_headers, timeout=10)
                notif_response.raise_for_status()
                print(f"✓ Sent notifications/initialized")
            except Exception as e:
                print(f"Warning: Failed to send notifications/initialized: {e}")

            return server_session_id
        elif "result" in result:
            # Fallback to our generated session ID if server doesn't provide one
            print(f"✓ MCP session initialized: {session_id} (client-generated)")
            return session_id
        else:
            print(f"Failed to initialize session: {result}")
            return None
    except Exception as e:
        print(f"ERROR initializing session: {e}")
        return None


def call_mcp_tool(tool_name: str, session_id: str, arguments: dict = None, mcp_url: str = "http://localhost:8765/mcp"):
    """
    Call an MCP tool via HTTP POST.

    Args:
        tool_name: Name of the MCP tool to call (e.g., "run_unit_tests")
        session_id: MCP session ID from initialization
        arguments: Dictionary of arguments to pass to the tool
        mcp_url: URL of the MCP server

    Returns:
        Response data from the MCP tool
    """
    if arguments is None:
        arguments = {}

    # MCP protocol expects this structure
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": tool_name,
            "arguments": arguments
        }
    }

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "mcp-session-id": session_id
    }

    print(f"Calling MCP tool: {tool_name}")
    print(f"URL: {mcp_url}")
    print(f"Session ID: {session_id}")
    print(f"Payload: {json.dumps(payload, indent=2)}")
    print()

    try:
        response = requests.post(mcp_url, json=payload, headers=headers, timeout=1800)
        response.raise_for_status()

        # Parse SSE response
        result = parse_sse_response(response.text)
        return result

    except requests.exceptions.Timeout:
        print("ERROR: Request timed out after 30 minutes")
        return None
    except requests.exceptions.ConnectionError as e:
        print(f"ERROR: Could not connect to MCP server at {mcp_url}")
        print(f"Make sure the container is running with: hud dev")
        print(f"Error: {e}")
        return None
    except requests.exceptions.HTTPError as e:
        print(f"ERROR: HTTP error occurred: {e}")
        print(f"Response: {response.text}")
        return None
    except Exception as e:
        print(f"ERROR: {e}")
        return None


def list_mcp_tools(session_id: str, mcp_url: str = "http://localhost:8765/mcp"):
    """List all available MCP tools."""
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": {}
    }

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "mcp-session-id": session_id
    }

    try:
        response = requests.post(mcp_url, json=payload, headers=headers, timeout=10)
        response.raise_for_status()

        # Parse SSE response
        result = parse_sse_response(response.text)
        return result
    except Exception as e:
        print(f"ERROR listing tools: {e}")
        return None


def test_run_unit_tests():
    """Test the run_unit_tests MCP tool."""
    print("="*80)
    print("TESTING MCP TOOL: run_unit_tests")
    print("="*80)
    print()

    # Initialize MCP session
    print("Step 0: Initializing MCP session...")
    print("-"*80)
    session_id = initialize_mcp_session()
    if not session_id:
        print("✗ Failed to initialize MCP session")
        return False
    print()

    # First, list available tools to verify run_unit_tests is exposed
    print("Step 1: Listing available MCP tools...")
    print("-"*80)
    tools_result = list_mcp_tools(session_id)

    if tools_result and "result" in tools_result:
        tools = tools_result["result"].get("tools", [])
        print(f"Found {len(tools)} MCP tools:")
        for tool in tools:
            tool_name = tool.get("name", "Unknown")
            tool_desc = tool.get("description", "No description")
            print(f"  - {tool_name}: {tool_desc[:80]}")

        # Check if run_unit_tests is available
        run_unit_tests_found = any(t.get("name") == "run_unit_tests" for t in tools)
        if not run_unit_tests_found:
            print()
            print("ERROR: run_unit_tests tool not found in MCP server!")
            print("Make sure the container is running and CVE tools are loaded.")
            return False
        print()
        print("✓ run_unit_tests tool is available")
    else:
        print("Could not list tools, but will try to call run_unit_tests anyway...")

    print()
    print("Step 2: Calling run_unit_tests tool...")
    print("-"*80)
    print("This may take 2-5 minutes for smart test selection...")
    print()

    # Call the run_unit_tests tool
    result = call_mcp_tool("run_unit_tests", session_id, arguments={})

    if result is None:
        print()
        print("✗ Failed to call run_unit_tests tool")
        return False

    print()
    print("="*80)
    print("MCP TOOL RESPONSE")
    print("="*80)
    print()

    # Parse the result
    if "result" in result:
        tool_result = result["result"]

        # MCP tools return content blocks
        if "content" in tool_result:
            for content_block in tool_result["content"]:
                if content_block.get("type") == "text":
                    text = content_block.get("text", "")

                    # Try to parse as JSON (metadata from run_unit_tests)
                    try:
                        metadata = json.loads(text)
                        print("Test Results:")
                        print(json.dumps(metadata, indent=2))

                        # Print summary
                        print()
                        print("="*80)
                        print("SUMMARY")
                        print("="*80)
                        print(f"Overall Success: {metadata.get('overall_success', 'Unknown')}")
                        print(f"Summary: {metadata.get('summary', 'No summary')}")

                        # Print impact analysis
                        if "impact_analysis" in metadata:
                            impact = metadata["impact_analysis"]
                            print()
                            print("Impact Analysis:")
                            print(f"  Changed files: {len(impact.get('changed_files', []))}")
                            print(f"  MLflow source files: {len(impact.get('mlflow_source_files', []))}")
                            print(f"  Test files: {len(impact.get('test_files', []))}")
                            print(f"  Test directories: {len(impact.get('test_directories', []))}")

                            if impact.get('mapping_details'):
                                print()
                                print("File Mappings:")
                                for mapping in impact['mapping_details']:
                                    print(f"  {mapping.get('source_file', 'Unknown')}")
                                    if mapping.get('matched_test_file'):
                                        print(f"    → {mapping['matched_test_file']}")
                                    if mapping.get('matched_test_directory'):
                                        print(f"    → {mapping['matched_test_directory']}/")

                        # Check if tests passed
                        if metadata.get('overall_success'):
                            print()
                            print("✓ Tests PASSED via MCP tool")
                            return True
                        else:
                            print()
                            print("✗ Tests FAILED or had errors")
                            if "error" in metadata:
                                print(f"Error: {metadata['error']}")
                            return False

                    except json.JSONDecodeError:
                        # Not JSON, just print the text
                        print("Raw response:")
                        print(text)
                        return False
        else:
            print("Unexpected response format:")
            print(json.dumps(tool_result, indent=2))
            return False

    elif "error" in result:
        error = result["error"]
        print(f"MCP Error: {error.get('message', 'Unknown error')}")
        if "data" in error:
            print(f"Details: {error['data']}")
        return False

    else:
        print("Unexpected response structure:")
        print(json.dumps(result, indent=2))
        return False


def main():
    """Main entry point."""
    print()
    print("MCP run_unit_tests Tool Tester")
    print("="*80)
    print()
    print("This script tests the run_unit_tests MCP tool to verify:")
    print("  1. Smart test selection is working")
    print("  2. Test impact analysis functions correctly")
    print("  3. Results are properly returned via MCP")
    print()

    # Test the tool
    success = test_run_unit_tests()

    print()
    print("="*80)
    if success:
        print("✓ MCP tool test PASSED")
        print()
        print("The run_unit_tests tool is working correctly via MCP!")
        sys.exit(0)
    else:
        print("✗ MCP tool test FAILED")
        print()
        print("There may be an issue with the MCP tool or test execution.")
        print("Check the logs above for details.")
        sys.exit(1)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\nTest interrupted by user.")
        sys.exit(130)
    except Exception as e:
        print(f"\n\nFatal error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
