"""Deterministic .mcpb packager and Official MCP Registry server.json updater for mcpguard-core."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import tomllib
import zipfile
from pathlib import Path
from typing import Any

from mcpguard_core import __version__


def _resolve_default_root() -> Path:
    here = Path(__file__).resolve()
    if len(here.parents) >= 3:
        cand = here.parents[2]
        if (cand / "pyproject.toml").is_file() and (cand / "src" / "mcpguard_core").is_dir():
            return cand
    return Path.cwd().resolve()


def _normalized_zip_bytes(path: Path) -> bytes:
    raw = path.read_bytes()
    if path.suffix.lower() in {".py", ".md", ".txt", ".json", ".toml", ".yaml", ".yml"} or path.name == "LICENSE":
        raw = raw.replace(b"\r\n", b"\n")
    return raw


def build_mcpb(
    repo_root: Path | None = None,
    output_dir: Path | None = None,
    server_json_path: Path | None = None,
    repo_slug: str = "qwnzkkldsfai/mcpguard-core",
    oci_image_repo: str | None = None,
) -> dict[str, Any]:
    """Create deterministic POSIX-compatible .mcpb zip archive and optionally stamp server.json."""
    root = (repo_root or _resolve_default_root()).resolve()
    pyproj = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    version = str(pyproj["project"].get("version", __version__))
    out = (output_dir or (root / "dist")).resolve()
    out.mkdir(parents=True, exist_ok=True)

    mcpb_name = f"mcpguard-core-mcp-{version}.mcpb"
    mcpb_path = out / mcpb_name

    manifest = {
        "manifest_version": "0.1",
        "name": "mcpguard-core",
        "version": version,
        "description": str(pyproj["project"].get("description", "MCPGuard Core MCP server")),
        "author": {"name": "Operation Self-Sustain Engineering", "url": f"https://github.com/{repo_slug}"},
        "license": "MIT",
        "server": {
            "type": "python",
            "entry_point": "server/main.py",
            "mcp_config": {
                "command": "python3",
                "args": ["${__dirname}/server/main.py"],
                "env": {"PYTHONUNBUFFERED": "1"},
                "platform_overrides": {
                    "win32": {
                        "command": "python",
                        "args": ["${__dirname}/server/main.py"],
                        "env": {"PYTHONUNBUFFERED": "1"},
                    }
                },
            },
        },
        "compatibility": {
            "platforms": ["darwin", "win32", "linux"],
            "runtimes": {"python": ">=3.11 <4"},
        },
    }

    entry_main = (
        b"from __future__ import annotations\n"
        b"import sys\n"
        b"from pathlib import Path\n\n"
        b"SRC_DIR = Path(__file__).resolve().parent.parent / 'src'\n"
        b"if str(SRC_DIR) not in sys.path:\n"
        b"    sys.path.insert(0, str(SRC_DIR))\n\n"
        b"from mcpguard_core.cli import main\n\n"
        b"if __name__ == '__main__':\n"
        b"    raise SystemExit(main(['mcp-stdio']))\n"
    )

    fixed_dt = (2026, 12, 1, 0, 0, 0)
    skip_names = {".DS_Store", "Thumbs.db"}
    skip_suffixes = {".pyc", ".pyo", ".pyd", ".tmp", ".orig"}

    with zipfile.ZipFile(mcpb_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        def _add_bytes(arcname: str, data: bytes) -> None:
            zi = zipfile.ZipInfo(arcname, date_time=fixed_dt)
            zi.create_system = 3
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            zf.writestr(zi, data)

        _add_bytes("manifest.json", (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
        _add_bytes("server/main.py", entry_main)
        for root_file in ("LICENSE", "README.md", "README.zh-CN.md", "pyproject.toml"):
            p = root / root_file
            if p.is_file():
                _add_bytes(root_file, _normalized_zip_bytes(p))
        for folder in ("src", "eval"):
            base = root / folder
            if not base.is_dir():
                continue
            for item in sorted(base.rglob("*")):
                if (
                    not item.is_file()
                    or "__pycache__" in item.parts
                    or item.name in skip_names
                    or item.suffix in skip_suffixes
                ):
                    continue
                rel = item.relative_to(root).as_posix()
                _add_bytes(rel, _normalized_zip_bytes(item))

    digest = hashlib.sha256(mcpb_path.read_bytes()).hexdigest()
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise AssertionError(f"Unexpected SHA-256 digest: {digest}")

    download_url = f"https://github.com/{repo_slug}/releases/download/v{version}/{mcpb_name}"
    oci_base = (oci_image_repo or f"ghcr.io/{repo_slug.lower()}").rstrip("/")

    if server_json_path is not None:
        srv = json.loads(server_json_path.read_text(encoding="utf-8"))
        srv["version"] = version
        existing_oci = next(
            (p for p in srv.get("packages", []) if isinstance(p, dict) and p.get("registryType") == "oci"),
            None,
        )
        oci_entry = dict(existing_oci) if isinstance(existing_oci, dict) else {}
        oci_entry["registryType"] = "oci"
        oci_entry["identifier"] = f"{oci_base}:{version}"
        oci_entry.setdefault("transport", {"type": "stdio"})
        srv["packages"] = [
            {
                "registryType": "mcpb",
                "identifier": download_url,
                "version": version,
                "fileSha256": digest,
                "transport": {"type": "stdio"},
            },
            oci_entry,
        ]
        server_json_path.write_text(json.dumps(srv, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    return {
        "version": version,
        "mcpb_path": str(mcpb_path),
        "sha256": digest,
        "identifier": download_url,
        "oci_identifier": f"{oci_base}:{version}",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build mcpguard-core MCPB bundle.")
    parser.add_argument("--repo-root", type=Path, default=_resolve_default_root())
    parser.add_argument("--output-dir", type=Path, default=None)
    parser.add_argument("--update-server-json", type=Path, default=None)
    parser.add_argument("--oci-image-repo", default=None)
    args = parser.parse_args(argv)
    res = build_mcpb(
        repo_root=args.repo_root,
        output_dir=args.output_dir,
        server_json_path=args.update_server_json,
        oci_image_repo=args.oci_image_repo,
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
