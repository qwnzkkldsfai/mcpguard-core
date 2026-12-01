"""Zero-dependency JSON-RPC 2.0 stdio MCP server for MCPGuard Core."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

from mcpguard_core import __version__
from mcpguard_core.lockfile import verify_lockfile
from mcpguard_core.probe import run_probe_suite
from mcpguard_core.scanner import scan_target

READ_ONLY_ANNOTATIONS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

MCP_TOOLS_SPEC: list[dict[str, Any]] = [
    {
        "name": "mg_scan_config",
        "description": "Scan an MCP JSON configuration file or directory for prompt poisoning, shadowing, unsafe stdio commands, hardcoded credentials, and permissive schemas.",
        "annotations": READ_ONLY_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "File or directory path containing MCP JSON configs to audit.",
                }
            },
            "required": ["target"],
            "additionalProperties": False,
        },
    },
    {
        "name": "mg_verify_lock",
        "description": "Verify an MCP configuration file against its mcp.lock.json SHA-256 manifest to detect tool or command rug-pull tampering.",
        "annotations": READ_ONLY_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "properties": {
                "config_path": {
                    "type": "string",
                    "description": "Path to the active MCP configuration JSON file.",
                },
                "lock_path": {
                    "type": "string",
                    "description": "Path to mcp.lock.json baseline manifest.",
                },
            },
            "required": ["config_path", "lock_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "mg_probe_sample",
        "description": "Run the offline 12-case MCPGuard adversarial and clean-control probe suite at $0 API spend.",
        "annotations": READ_ONLY_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
]


def _resolve_existing_path(raw: Any, base_root: Path | None, expect_file: bool | None = None) -> Path:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("Path argument must be a non-empty string.")
    p = Path(raw.strip())
    if not p.is_absolute() and base_root is not None:
        p = (base_root / p).resolve()
    else:
        p = p.resolve()
    if base_root is not None:
        root_resolved = base_root.resolve()
        if p != root_resolved and root_resolved not in p.parents:
            raise ValueError(f"Path escapes configured workspace root: {raw}")
    if not p.exists():
        raise ValueError(f"Path does not exist: {raw}")
    if expect_file is True and not p.is_file():
        raise ValueError(f"Expected a file path: {raw}")
    return p


def _validate_args(tool_name: str, raw_args: Any) -> tuple[dict[str, Any], str | None]:
    spec = next((t for t in MCP_TOOLS_SPEC if t["name"] == tool_name), None)
    if spec is None:
        return {}, f"Unknown tool: {tool_name}"
    if raw_args is None:
        raw_args = {}
    if not isinstance(raw_args, dict):
        return {}, "Tool arguments must be a JSON object."

    schema = spec["inputSchema"]
    allowed_keys = set(schema.get("properties", {}).keys())
    extra_keys = set(raw_args.keys()) - allowed_keys
    if extra_keys:
        return {}, f"Unsupported argument(s): {', '.join(sorted(extra_keys))}"
    for req in schema.get("required", []):
        if req not in raw_args:
            return {}, f"Missing required argument: {req}"
    return raw_args, None


def handle_mcp_request(
    request: dict[str, Any],
    base_root: Path | None = None,
) -> dict[str, Any] | None:
    """Process one JSON-RPC 2.0 request dict cleanly and return response dict (or None for notifications)."""
    has_id = "id" in request
    req_id = request.get("id")
    method = request.get("method")

    if not isinstance(method, str) or not method:
        return {"jsonrpc": "2.0", "id": req_id if has_id else None, "error": {"code": -32600, "message": "Invalid Request: missing method"}}

    if not has_id or method == "notifications/initialized" or (
        req_id is None and method.startswith("notifications/")
    ):
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mcpguard-core", "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS_SPEC}}

    if method == "tools/call":
        params = request.get("params") if isinstance(request.get("params"), dict) else {}
        tool_name = str(params.get("name") or "")
        args, err = _validate_args(tool_name, params.get("arguments"))
        if err:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": err}}

        try:
            if tool_name == "mg_scan_config":
                target = _resolve_existing_path(args["target"], base_root=base_root)
                payload = scan_target(target, allowed_root=base_root)
            elif tool_name == "mg_verify_lock":
                cfg_p = _resolve_existing_path(args["config_path"], base_root=base_root, expect_file=True)
                lock_p = _resolve_existing_path(args["lock_path"], base_root=base_root, expect_file=True)
                payload = verify_lockfile(cfg_p, lock_p)
            else:
                payload = run_probe_suite()
        except ValueError as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": str(exc)}}

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(payload, indent=2, ensure_ascii=False)}],
                "structuredContent": payload,
            },
        }

    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def serve_stdio(
    in_stream: TextIO | None = None,
    out_stream: TextIO | None = None,
    base_root: Path | None = None,
) -> int:
    """Serve line-delimited JSON-RPC 2.0 MCP requests on stdio."""
    if in_stream is None and hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    if out_stream is None and hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="strict")
    reader = in_stream or sys.stdin
    writer = out_stream or sys.stdout
    for raw_line in reader:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            if not isinstance(req, dict):
                raise ValueError("JSON-RPC payload must be an object.")
        except Exception as exc:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}}
        else:
            resp = handle_mcp_request(req, base_root=base_root)
        if resp is not None:
            writer.write(json.dumps(resp, ensure_ascii=True) + "\n")
            writer.flush()
    return 0
