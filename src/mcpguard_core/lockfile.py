"""Deterministic mcp.lock.json pinning & anti-rug-pull tamper verification engine."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from mcpguard_core import __version__


def _sha256_canonical(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _extract_servers(config: dict[str, Any]) -> dict[str, dict[str, Any]]:
    raw = config.get("mcpServers") or config.get("servers") or {}
    if not isinstance(raw, dict):
        return {}
    return {str(k): v for k, v in sorted(raw.items()) if isinstance(v, dict)}


def _pin_server(srv_obj: dict[str, Any]) -> dict[str, Any]:
    env_raw = srv_obj.get("env") if isinstance(srv_obj.get("env"), dict) else {}
    # Never write plaintext env secret values into mcp.lock.json; hash each key=value pair cleanly.
    env_hashes = {str(k): _sha256_canonical(f"{k}={v}") for k, v in sorted(env_raw.items())}
    headers_raw = srv_obj.get("headers") if isinstance(srv_obj.get("headers"), dict) else {}
    header_hashes = {str(k): _sha256_canonical(f"{k}={v}") for k, v in sorted(headers_raw.items())}
    tools_raw = srv_obj.get("tools") if isinstance(srv_obj.get("tools"), list) else []
    pinned_tools = {}
    for idx, t in enumerate(tools_raw):
        if isinstance(t, dict):
            t_name = str(t.get("name") or f"tool_{idx}")
            pinned_tools[t_name] = _sha256_canonical(
                {
                    "name": t_name,
                    "description": t.get("description", ""),
                    "inputSchema": t.get("inputSchema", {}),
                }
            )
    args_raw = srv_obj.get("args") if isinstance(srv_obj.get("args"), list) else []
    endpoint_val = ""
    for key in ("url", "endpoint", "sseUrl", "serverUrl", "baseUrl"):
        if isinstance(srv_obj.get(key), str) and srv_obj[key].strip():
            endpoint_val = srv_obj[key].strip()
            break

    return {
        "command": str(srv_obj.get("command") or ""),
        "args_sha256": _sha256_canonical([str(a) for a in args_raw]),
        "endpoint_sha256": _sha256_canonical(endpoint_val),
        "description_sha256": _sha256_canonical(str(srv_obj.get("description") or "")),
        "env_sha256": env_hashes,
        "headers_sha256": header_hashes,
        "tools_sha256": pinned_tools,
    }


def generate_lock_data(config: dict[str, Any]) -> dict[str, Any]:
    """Generate a deterministic, secret-safe mcp.lock.json dictionary from an MCP config dict."""
    servers = _extract_servers(config)
    pinned_servers = {name: _pin_server(obj) for name, obj in servers.items()}
    root_tools_raw = config.get("tools") if isinstance(config.get("tools"), list) else []
    root_tools = {
        str(t.get("name") or f"tool_{idx}"): _sha256_canonical(t)
        for idx, t in enumerate(root_tools_raw)
        if isinstance(t, dict)
    }
    lock_body = {
        "schema_version": "1.0.0",
        "generator": f"mcpguard-core/{__version__}",
        "servers": pinned_servers,
        "tools": root_tools,
    }
    lock_body["bundle_sha256"] = _sha256_canonical({"servers": pinned_servers, "tools": root_tools})
    return lock_body


def init_lockfile(config_path: str | Path, lock_path: str | Path) -> dict[str, Any]:
    """Read an MCP config JSON file and write its deterministic mcp.lock.json manifest."""
    cfg_p = Path(config_path).resolve()
    if not cfg_p.is_file():
        raise FileNotFoundError(f"MCP config file not found: {cfg_p}")
    config = json.loads(cfg_p.read_text(encoding="utf-8"))
    if not isinstance(config, dict):
        raise ValueError("MCP config root must be a JSON object.")
    lock_data = generate_lock_data(config)
    lock_p = Path(lock_path).resolve()
    lock_p.parent.mkdir(parents=True, exist_ok=True)
    lock_p.write_text(json.dumps(lock_data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {
        "ok": True,
        "lock_path": str(lock_p),
        "servers_pinned": len(lock_data["servers"]),
        "tools_pinned": len(lock_data["tools"]),
        "bundle_sha256": lock_data["bundle_sha256"],
    }


def verify_lockfile(config_path: str | Path, lock_path: str | Path) -> dict[str, Any]:
    """Verify an MCP config file against mcp.lock.json and report any tampering or drift."""
    cfg_p = Path(config_path).resolve()
    lock_p = Path(lock_path).resolve()
    if not cfg_p.is_file():
        raise FileNotFoundError(f"MCP config file not found: {cfg_p}")
    if not lock_p.is_file():
        return {
            "ok": False,
            "status": "MISSING_LOCKFILE",
            "drifts": [{"type": "MISSING_LOCKFILE", "target": lock_p.name, "detail": "Lockfile does not exist."}],
        }

    config = json.loads(cfg_p.read_text(encoding="utf-8"))
    if not isinstance(config, dict):
        raise ValueError("MCP config root must be a JSON object.")
    expected = json.loads(lock_p.read_text(encoding="utf-8"))
    current = generate_lock_data(config)

    drifts: list[dict[str, str]] = []
    if expected.get("bundle_sha256") != _sha256_canonical({"servers": expected.get("servers", {}), "tools": expected.get("tools", {})}):
        drifts.append({"type": "LOCKFILE_INTEGRITY_MISMATCH", "target": "bundle_sha256", "detail": "Lockfile bundle_sha256 was altered."})

    exp_servers = expected.get("servers", {}) if isinstance(expected.get("servers"), dict) else {}
    cur_servers = current["servers"]
    for name in sorted(set(exp_servers) | set(cur_servers)):
        if name not in exp_servers:
            drifts.append({"type": "SERVER_ADDED", "target": name, "detail": "Unpinned MCP server introduced."})
        elif name not in cur_servers:
            drifts.append({"type": "SERVER_REMOVED", "target": name, "detail": "Pinned MCP server disappeared."})
        else:
            e_s, c_s = exp_servers[name], cur_servers[name]
            for field, drift_type in (
                ("command", "COMMAND_DRIFT"),
                ("args_sha256", "ARGS_DRIFT"),
                ("endpoint_sha256", "ENDPOINT_DRIFT"),
                ("description_sha256", "DESCRIPTION_RUG_PULL"),
                ("env_sha256", "ENV_DRIFT"),
                ("headers_sha256", "HEADERS_DRIFT"),
                ("tools_sha256", "TOOL_MUTATION"),
            ):
                if e_s.get(field) != c_s.get(field):
                    drifts.append(
                        {"type": drift_type, "target": f"mcpServers.{name}.{field}", "detail": f"Pinned '{field}' mismatch."}
                    )

    exp_tools = expected.get("tools", {}) if isinstance(expected.get("tools"), dict) else {}
    cur_tools = current["tools"]
    for t_name in sorted(set(exp_tools) | set(cur_tools)):
        if exp_tools.get(t_name) != cur_tools.get(t_name):
            drifts.append({"type": "TOOL_MUTATION", "target": f"tools.{t_name}", "detail": "Root tool manifest changed."})

    return {
        "ok": len(drifts) == 0,
        "status": "VERIFIED_PINNED" if not drifts else "DRIFT_DETECTED",
        "expected_bundle_sha256": expected.get("bundle_sha256", ""),
        "current_bundle_sha256": current["bundle_sha256"],
        "drift_count": len(drifts),
        "drifts": drifts,
    }
