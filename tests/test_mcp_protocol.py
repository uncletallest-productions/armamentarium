"""Stdio-level MCP compatibility tests for the filesystem server.

These tests deliberately exercise the wire protocol instead of importing the
FastMCP application object.  That is where Codex's ``server/discover`` probe
interacts with the legacy ``initialize`` lifecycle.

The discovery test accepts either a proper modern discovery result or a clean
JSON-RPC method-not-found response.  A legacy server may reject discovery, but
it must not turn the request into a Pydantic validation cascade that prevents a
client from falling back to ``initialize``.
"""

from __future__ import annotations

import json
import os
import select
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SERVER_MODULE = "armamentarium.mcp_router.server"
DISCOVER = "server/discover"
LEGACY_VERSION = "2025-06-18"


class McpStdioServerTest(unittest.TestCase):
    """Run a real armamentarium-fs child over newline-delimited JSON-RPC."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "root"
        self.root.mkdir()
        self.config = Path(self.tmp.name) / "router.json"
        self.config.write_text(json.dumps({
            "roots": [{"path": str(self.root), "access": "rw"}],
            "backends": ["local"],
        }))
        env = os.environ.copy()
        env["ARMAMENTARIUM_ROUTER_CONFIG"] = str(self.config)
        env["PYTHONUNBUFFERED"] = "1"
        self.proc = subprocess.Popen(
            [sys.executable, "-m", SERVER_MODULE],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )

    def tearDown(self):
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.communicate(timeout=5)
        self.tmp.cleanup()

    def send(self, message: dict) -> dict:
        self.assertIsNotNone(self.proc.stdin)
        self.assertIsNotNone(self.proc.stdout)
        self.proc.stdin.write(json.dumps(message) + "\n")
        self.proc.stdin.flush()

        ready, _, _ = select.select([self.proc.stdout], [], [], 5)
        self.assertTrue(ready, "MCP server did not respond within 5 seconds")
        line = self.proc.stdout.readline()
        self.assertTrue(line, "MCP server closed stdout without a response")
        return json.loads(line)

    def send_notification(self, message: dict) -> None:
        """Send a JSON-RPC notification, which must not produce a response."""
        self.assertIsNotNone(self.proc.stdin)
        self.proc.stdin.write(json.dumps(message) + "\n")
        self.proc.stdin.flush()

    def initialize(self, request_id: int = 1) -> dict:
        return self.send({
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "initialize",
            "params": {
                "protocolVersion": LEGACY_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "armamentarium-tests", "version": "1"},
            },
        })

    def initialized(self) -> None:
        self.send_notification({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
        })

    def test_discover_is_a_valid_result_or_clean_unknown_method(self):
        response = self.send({
            "jsonrpc": "2.0",
            "id": 1,
            "method": DISCOVER,
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientInfo": {
                        "name": "armamentarium-tests",
                        "version": "1",
                    },
                    "io.modelcontextprotocol/clientCapabilities": {},
                }
            },
        })

        self.assertEqual(response.get("jsonrpc"), "2.0")
        if "result" in response:
            result = response["result"]
            self.assertEqual(result.get("resultType"), "complete")
            self.assertIsInstance(result.get("supportedVersions"), list)
            self.assertIn("tools", result.get("capabilities", {}))
        else:
            error = response.get("error", {})
            self.assertEqual(error.get("code"), -32601)
            self.assertNotIn("Input should be", error.get("message", ""))

    def test_legacy_initialize_still_succeeds(self):
        response = self.initialize()
        self.assertEqual(response.get("id"), 1)
        self.assertIn("result", response)
        self.assertEqual(response["result"]["protocolVersion"], LEGACY_VERSION)
        self.assertEqual(response["result"]["serverInfo"]["name"], "armamentarium_fs_mcp")

    def test_unknown_method_is_json_rpc_method_not_found(self):
        response = self.send({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "armamentarium/tests/unknown",
            "params": {},
        })
        self.assertEqual(response.get("error", {}).get("code"), -32601)

    def test_tools_list_exposes_the_filesystem_surface(self):
        self.initialize()
        self.initialized()
        response = self.send({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {},
        })
        self.assertIn("result", response)
        names = {tool["name"] for tool in response["result"]["tools"]}
        self.assertEqual(names, {
            "arma_read_file",
            "arma_write_file",
            "arma_delete_path",
            "arma_list_directory",
            "arma_stat",
            "arma_search_files",
            "arma_exec",
            "arma_exec_rules",
            "arma_router_status",
        })

    def test_tools_call_works_after_legacy_initialize(self):
        self.initialize()
        self.initialized()
        response = self.send({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "arma_router_status", "arguments": {}},
        })
        self.assertIn("result", response)
        text = response["result"]["content"][0]["text"]
        status = json.loads(text)
        self.assertEqual(status["config_source"], str(self.config))
        self.assertEqual(status["backends"], [{"name": "local", "available": True}])


if __name__ == "__main__":
    unittest.main()
