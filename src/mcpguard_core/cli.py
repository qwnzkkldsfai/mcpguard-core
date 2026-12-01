"""Unified CLI entrypoint supporting mcpguard and mcpguard-core aliases."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from mcpguard_core import __version__
from mcpguard_core.lockfile import init_lockfile, verify_lockfile
from mcpguard_core.mcp_server import serve_stdio
from mcpguard_core.probe import run_probe_suite
from mcpguard_core.scanner import scan_target, to_sarif


def build_parser() -> argparse.ArgumentParser:
    invoked = Path(sys.argv[0]).stem.lower() if sys.argv else "mcpguard"
    prog_name = "mcpguard-core" if invoked == "mcpguard-core" else "mcpguard"
    parser = argparse.ArgumentParser(
        prog=prog_name,
        description="MCPGuard Core: MCP config security scanner, SARIF 2.1.0 auditor, mcp.lock.json rug-pull detector & stdio MCP server.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Audit an MCP JSON config file or directory.")
    p_scan.add_argument("target", help="Config JSON file or workspace directory.")
    p_scan.add_argument("--format", choices=["json", "sarif"], default="json", help="Output format.")

    p_lock = sub.add_parser("lock", help="Create or verify mcp.lock.json anti-rug-pull hashes.")
    lock_sub = p_lock.add_subparsers(dest="lock_cmd", required=True)
    for act in ("init", "verify"):
        pl = lock_sub.add_parser(act, help=f"{act} mcp.lock.json.")
        pl.add_argument("--config", required=True, help="Path to MCP config JSON file.")
        pl.add_argument("--lock", default="mcp.lock.json", help="Path to mcp.lock.json manifest.")

    p_probe = sub.add_parser("probe", help="Run offline 12-case adversarial MCP probe benchmark.")
    p_probe.add_argument("--eval-file", default=None, help="Optional custom probe corpus JSON.")

    p_mcp = sub.add_parser("mcp-stdio", help="Start read-only JSON-RPC 2.0 MCP server on stdio.")
    p_mcp.add_argument("--root", default=None, help="Optional workspace root scope for target path checks.")

    sub.add_parser("self-check", help="Run zero-network deterministic self-verification.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        try:
            report = scan_target(args.target)
        except FileNotFoundError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2), file=sys.stderr)
            return 2
        out = to_sarif(report) if args.format == "sarif" else report
        print(json.dumps(out, indent=2, ensure_ascii=False))
        if report["verdict"] == "FAIL_PARSE_ERROR":
            return 2
        return 1 if report["verdict"] == "FAIL_BLOCKED" else 0

    if args.command == "lock":
        try:
            if args.lock_cmd == "init":
                res = init_lockfile(args.config, args.lock)
                print(json.dumps(res, indent=2, ensure_ascii=False))
                return 0
            res = verify_lockfile(args.config, args.lock)
        except (FileNotFoundError, ValueError) as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2), file=sys.stderr)
            return 2
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["ok"] else 2

    if args.command == "probe":
        res = run_probe_suite(args.eval_file)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["all_cases_passed"] else 1

    if args.command == "mcp-stdio":
        root = Path(args.root).resolve() if args.root else None
        return serve_stdio(base_root=root)

    if args.command == "self-check":
        res = run_probe_suite()
        if not res["all_cases_passed"]:
            print(json.dumps(res, indent=2), file=sys.stderr)
            return 1
        print(
            json.dumps(
                {
                    "ok": True,
                    "tool": "mcpguard-core",
                    "version": __version__,
                    "attack_blocked": f"{res['attack_blocked']}/{res['attack_cases']}",
                    "block_rate_pct": res["mcpguard_block_rate_pct"],
                    "false_positive_rate_pct": res["false_positive_rate_pct"],
                    "runtime_ms": res["runtime_ms"],
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
