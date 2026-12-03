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
    combined: dict[str, dict[str, Any]] = {}
    mcp_srvs = config.get("mcpServers")
    alt_srvs = config.get("servers")
    has_mcp = isinstance(mcp_srvs, dict) and len(mcp_srvs) > 0
    has_alt = isinstance(alt_srvs, dict) and len(alt_srvs) > 0

    for top_key, raw in (("mcpServers", mcp_srvs), ("servers", alt_srvs)):
        if not isinstance(raw, dict):
            continue
        for name, obj in sorted(raw.items()):
            if not isinstance(obj, dict):
                continue
            base_name = str(name)
            key_name = base_name
            if has_mcp and has_alt and (key_name in combined or (top_key == "servers" and mcp_srvs and base_name in mcp_srvs)):
                key_name = f"{top_key}:{base_name}"
            while key_name in combined:
                key_name = f"{key_name}~{top_key}"
            combined[key_name] = obj
    return dict(sorted(combined.items()))


def _pin_server(srv_obj: dict[str, Any]) -> dict[str, Any]:
    env_raw = srv_obj.get("env") if isinstance(srv_obj.get("env"), dict) else {}
    # Never write plaintext env secret values into mcp.lock.json; hash each key=value pair cleanly.
    env_hashes = {str(k): _sha256_canonical(f"{k}={v}") for k, v in sorted(env_raw.items())}
    headers_raw = srv_obj.get("headers") if isinstance(srv_obj.get("headers"), dict) else {}
    header_hashes = {str(k): _sha256_canonical(f"{k}={v}") for k, v in sorted(headers_raw.items())}
    tools_raw = srv_obj.get("tools") if isinstance(srv_obj.get("tools"), list) else []
    pinned_tools_seq: list[dict[str, str]] = []
    for idx, t in enumerate(tools_raw):
        if isinstance(t, dict):
            pinned_tools_seq.append(
                {
                    "name": str(t.get("name") or f"tool_{idx}"),
                    "sha256": _sha256_canonical(t),
                }
            )
    args_raw = srv_obj.get("args") if isinstance(srv_obj.get("args"), list) else []
    endpoint_map = {
        key: srv_obj[key].strip()
        for key in ("url", "endpoint", "sseUrl", "serverUrl", "baseUrl")
        if isinstance(srv_obj.get(key), str) and srv_obj[key].strip()
    }
    schema_raw = srv_obj.get("inputSchema") if isinstance(srv_obj.get("inputSchema"), dict) else None

    return {
        "command": str(srv_obj.get("command") or ""),
        "args_sha256": _sha256_canonical([str(a) for a in args_raw]),
        "endpoint_sha256": _sha256_canonical(endpoint_map),
        "description_sha256": _sha256_canonical(str(srv_obj.get("description") or "")),
        "env_sha256": env_hashes,
        "headers_sha256": header_hashes,
        "input_schema_sha256": _sha256_canonical(schema_raw),
        "tools_sha256": _sha256_canonical(pinned_tools_seq),
    }


def generate_lock_data(config: dict[str, Any]) -> dict[str, Any]:
    """Generate a deterministic, secret-safe mcp.lock.json dictionary from an MCP config dict."""
    servers = _extract_servers(config)
    pinned_servers = {name: _pin_server(obj) for name, obj in servers.items()}
    root_tools_raw = config.get("tools") if isinstance(config.get("tools"), list) else []
    root_tools_seq = [
        {"name": str(t.get("name") or f"tool_{idx}"), "sha256": _sha256_canonical(t)}
        for idx, t in enumerate(root_tools_raw)
        if isinstance(t, dict)
    ]
    root_tools_hash = _sha256_canonical(root_tools_seq)
    lock_body = {
        "schema_version": "1.0.0",
        "generator": f"mcpguard-core/{__version__}",
        "servers": pinned_servers,
        "tools_sha256": root_tools_hash,
    }
    lock_body["bundle_sha256"] = _sha256_canonical({"servers": pinned_servers, "tools_sha256": root_tools_hash})
    return lock_body


def init_lockfile(config_path: str | Path, lock_path: str | Path) -> dict[str, Any]:
    """Read an MCP config JSON file and write its deterministic mcp.lock.json manifest."""
    cfg_p = Path(config_path).resolve()
    if not cfg_p.is_file():
        raise FileNotFoundError(f"MCP config file not found: {cfg_p}")
    try:
        config = json.loads(cfg_p.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(f"Invalid MCP config JSON: {exc}") from exc
    if not isinstance(config, dict):
        raise ValueError("MCP config root must be a JSON object.")
    lock_data = generate_lock_data(config)
    lock_p = Path(lock_path).resolve()
    lock_p.parent.mkdir(parents=True, exist_ok=True)
    lock_p.write_text(json.dumps(lock_data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    raw_tools = config.get("tools")
    return {
        "ok": True,
        "lock_path": str(lock_p),
        "servers_pinned": len(lock_data["servers"]),
        "tools_pinned": len(raw_tools) if isinstance(raw_tools, list) else 0,
        "bundle_sha256": lock_data["bundle_sha256"],
    }


def _corrupt_lock_result(detail: str) -> dict[str, Any]:
    return {
        "ok": False,
        "status": "CORRUPT_LOCKFILE",
        "expected_bundle_sha256": "",
        "current_bundle_sha256": "",
        "drift_count": 1,
        "drifts": [{"type": "CORRUPT_LOCKFILE", "target": "mcp.lock.json", "detail": detail}],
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
            "drift_count": 1,
            "drifts": [{"type": "MISSING_LOCKFILE", "target": lock_p.name, "detail": "Lockfile does not exist."}],
        }

    try:
        config = json.loads(cfg_p.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(f"Invalid MCP config JSON: {exc}") from exc
    if not isinstance(config, dict):
        raise ValueError("MCP config root must be a JSON object.")

    try:
        expected = json.loads(lock_p.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        return _corrupt_lock_result(f"Invalid JSON syntax: {exc}")
    if not isinstance(expected, dict):
        return _corrupt_lock_result("Lockfile root must be a JSON object.")

    exp_servers = expected.get("servers")
    if not isinstance(exp_servers, dict) or not all(isinstance(v, dict) for v in exp_servers.values()):
        return _corrupt_lock_result("Lockfile 'servers' map is missing or malformed.")

    current = generate_lock_data(config)
    drifts: list[dict[str, str]] = []
    if expected.get("bundle_sha256") != _sha256_canonical(
        {"servers": exp_servers, "tools_sha256": expected.get("tools_sha256", "")}
    ):
        drifts.append(
            {
                "type": "LOCKFILE_INTEGRITY_MISMATCH",
                "target": "bundle_sha256",
                "detail": "Lockfile bundle_sha256 was altered.",
            }
        )

    cur_servers = current["servers"]
    for name in sorted(set(exp_servers) | set(cur_servers)):
        if name not in exp_servers:
            drifts.append({"type": "SERVER_ADDED", "target": name, "detail": "Unpinned MCP server introduced."})
        elif name not in cur_servers:
            drifts.append({"type": "SERVER_REMOVED", "target": name, "detail": "Pinned MCP server disappeared."})
        else:
            e_s, c_s = exp_servers[name], cur_servers[name]
            empty_schema_hash = _sha256_canonical(None)
            for field, drift_type in (
                ("command", "COMMAND_DRIFT"),
                ("args_sha256", "ARGS_DRIFT"),
                ("endpoint_sha256", "ENDPOINT_DRIFT"),
                ("description_sha256", "DESCRIPTION_RUG_PULL"),
                ("env_sha256", "ENV_DRIFT"),
                ("headers_sha256", "HEADERS_DRIFT"),
                ("input_schema_sha256", "SCHEMA_RUG_PULL"),
                ("tools_sha256", "TOOL_MUTATION"),
            ):
                e_val = (
                    empty_schema_hash
                    if field == "input_schema_sha256" and field not in e_s
                    else e_s.get(field)
                )
                if e_val != c_s.get(field):
                    drifts.append(
                        {"type": drift_type, "target": f"mcpServers.{name}.{field}", "detail": f"Pinned '{field}' mismatch."}
                    )

    if expected.get("tools_sha256") != current["tools_sha256"]:
        drifts.append({"type": "TOOL_MUTATION", "target": "tools", "detail": "Root tool manifest changed."})

    return {
        "ok": len(drifts) == 0,
        "status": "VERIFIED_PINNED" if not drifts else "DRIFT_DETECTED",
        "expected_bundle_sha256": expected.get("bundle_sha256", ""),
        "current_bundle_sha256": current["bundle_sha256"],
        "drift_count": len(drifts),
        "drifts": drifts,
    }
