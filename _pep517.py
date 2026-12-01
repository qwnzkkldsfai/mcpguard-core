"""Zero-dependency PEP 517 / PEP 660 pure-stdlib build backend for mcpguard-core."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import tarfile
import tomllib
import zipfile
from pathlib import Path
from typing import Any

SKIP_DIRS = {
    "__pycache__",
    ".git",
    ".venv",
    "venv",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    "dist",
    "build",
    ".worktrees",
}
SKIP_SUFFIXES = {".pyc", ".pyo", ".pyd"}


def _load_meta() -> tuple[str, str, str, str, dict[str, str], list[str], dict[str, list[str]], dict[str, str]]:
    data = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))
    proj = data["project"]
    extras = {
        str(k): [str(dep) for dep in deps]
        for k, deps in proj.get("optional-dependencies", {}).items()
    }
    urls = {str(k): str(v) for k, v in proj.get("urls", {}).items()}
    return (
        str(proj["name"]),
        str(proj["version"]),
        str(proj.get("description", "")),
        str(proj.get("requires-python", ">=3.11")),
        {str(k): str(v) for k, v in proj.get("scripts", {}).items()},
        [str(dep) for dep in proj.get("dependencies", [])],
        extras,
        urls,
    )


def _dist_norm(name: str) -> str:
    return name.replace("-", "_")


def _dist_info_files(
    name: str,
    version: str,
    summary: str,
    requires_python: str,
    scripts: dict[str, str],
    dependencies: list[str] | None = None,
    optional_deps: dict[str, list[str]] | None = None,
    project_urls: dict[str, str] | None = None,
) -> dict[str, bytes]:
    dist_info = f"{_dist_norm(name)}-{version}.dist-info"
    meta_lines = [
        "Metadata-Version: 2.1",
        f"Name: {name}",
        f"Version: {version}",
        f"Summary: {summary}",
        "License: MIT",
        f"Requires-Python: {requires_python}",
    ]
    for label, url in (project_urls or {}).items():
        meta_lines.append(f"Project-URL: {label}, {url}")
    for dep in dependencies or []:
        meta_lines.append(f"Requires-Dist: {dep}")
    for extra_name, extra_deps in sorted((optional_deps or {}).items()):
        meta_lines.append(f"Provides-Extra: {extra_name}")
        for dep in extra_deps:
            if ";" in dep:
                req_part, marker_part = [p.strip() for p in dep.split(";", 1)]
                meta_lines.append(f'Requires-Dist: {req_part}; ({marker_part}) and extra == "{extra_name}"')
            else:
                meta_lines.append(f'Requires-Dist: {dep} ; extra == "{extra_name}"')
    metadata = "\n".join(meta_lines) + "\n"
    wheel_txt = (
        "Wheel-Version: 1.0\n"
        "Generator: mcpguard-core-pep517 (0.1)\n"
        "Root-Is-Purelib: true\n"
        "Tag: py3-none-any\n"
    )
    ep_lines = ["[console_scripts]"] + [f"{cmd} = {target}" for cmd, target in sorted(scripts.items())]
    return {
        f"{dist_info}/METADATA": metadata.encode("utf-8"),
        f"{dist_info}/WHEEL": wheel_txt.encode("utf-8"),
        f"{dist_info}/entry_points.txt": ("\n".join(ep_lines) + "\n").encode("utf-8"),
        f"{dist_info}/top_level.txt": b"mcpguard_core\n",
    }


def _sha256_b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")


def get_requires_for_build_wheel(config_settings: dict[str, Any] | None = None) -> list[str]:
    del config_settings
    return []


def get_requires_for_build_editable(config_settings: dict[str, Any] | None = None) -> list[str]:
    del config_settings
    return []


def get_requires_for_build_sdist(config_settings: dict[str, Any] | None = None) -> list[str]:
    del config_settings
    return []


def prepare_metadata_for_build_wheel(
    metadata_directory: str,
    config_settings: dict[str, Any] | None = None,
) -> str:
    del config_settings
    name, version, summary, requires_python, scripts, dependencies, extras, urls = _load_meta()
    dist_info = f"{_dist_norm(name)}-{version}.dist-info"
    meta_files = _dist_info_files(name, version, summary, requires_python, scripts, dependencies, extras, urls)
    out_base = Path(metadata_directory)
    for rel, raw in meta_files.items():
        target = out_base / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
    return dist_info


def prepare_metadata_for_build_editable(
    metadata_directory: str,
    config_settings: dict[str, Any] | None = None,
) -> str:
    return prepare_metadata_for_build_wheel(metadata_directory, config_settings=config_settings)


def _write_wheel_from_entries(
    wheel_directory: str,
    entries: list[tuple[str, bytes]],
    dist_info: str,
    wheel_name: str,
) -> str:
    out_dir = Path(wheel_directory)
    out_dir.mkdir(parents=True, exist_ok=True)
    wheel_path = out_dir / wheel_name

    record_buf = io.StringIO()
    writer = csv.writer(record_buf, lineterminator="\n")

    with zipfile.ZipFile(wheel_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, raw in entries:
            zf.writestr(arcname, raw)
            writer.writerow([arcname, f"sha256={_sha256_b64(raw)}", str(len(raw))])
        record_name = f"{dist_info}/RECORD"
        writer.writerow([record_name, "", ""])
        zf.writestr(record_name, record_buf.getvalue().encode("utf-8"))

    return wheel_name


def build_wheel(
    wheel_directory: str,
    config_settings: dict[str, Any] | None = None,
    metadata_directory: str | None = None,
) -> str:
    del config_settings, metadata_directory
    name, version, summary, requires_python, scripts, dependencies, extras, urls = _load_meta()
    norm = _dist_norm(name)
    dist_info = f"{norm}-{version}.dist-info"
    wheel_name = f"{norm}-{version}-py3-none-any.whl"

    entries: list[tuple[str, bytes]] = []
    pkg_src = Path("src") / "mcpguard_core"
    for p in sorted(pkg_src.rglob("*")):
        if not p.is_file() or any(part in SKIP_DIRS for part in p.parts) or p.suffix.lower() in SKIP_SUFFIXES:
            continue
        entries.append((p.relative_to(Path("src")).as_posix(), p.read_bytes()))

    eval_dir = Path("eval")
    if eval_dir.is_dir():
        for f in sorted(eval_dir.glob("*.json")):
            entries.append((f"mcpguard_core/data/eval/{f.name}", f.read_bytes()))

    meta_files = _dist_info_files(name, version, summary, requires_python, scripts, dependencies, extras, urls)
    for rel in sorted(meta_files):
        entries.append((rel, meta_files[rel]))

    return _write_wheel_from_entries(wheel_directory, entries, dist_info, wheel_name)


def build_editable(
    wheel_directory: str,
    config_settings: dict[str, Any] | None = None,
    metadata_directory: str | None = None,
) -> str:
    del config_settings, metadata_directory
    name, version, summary, requires_python, scripts, dependencies, extras, urls = _load_meta()
    norm = _dist_norm(name)
    dist_info = f"{norm}-{version}.dist-info"
    wheel_name = f"{norm}-{version}-py3-none-any.whl"

    src_abs = str((Path.cwd() / "src").resolve())
    pth_line = f"import sys; sys.path.insert(0, {ascii(src_abs)})\n"
    entries: list[tuple[str, bytes]] = [(f"{norm}.pth", pth_line.encode("ascii"))]
    meta_files = _dist_info_files(name, version, summary, requires_python, scripts, dependencies, extras, urls)
    for rel in sorted(meta_files):
        entries.append((rel, meta_files[rel]))

    return _write_wheel_from_entries(wheel_directory, entries, dist_info, wheel_name)


def build_sdist(
    sdist_directory: str,
    config_settings: dict[str, Any] | None = None,
) -> str:
    del config_settings
    name, version, summary, requires_python, scripts, dependencies, extras, urls = _load_meta()
    norm = _dist_norm(name)
    top_dir = f"{norm}-{version}"
    sdist_name = f"{top_dir}.tar.gz"
    out_dir = Path(sdist_directory)
    out_dir.mkdir(parents=True, exist_ok=True)
    sdist_path = out_dir / sdist_name

    pkg_info_files = _dist_info_files(name, version, summary, requires_python, scripts, dependencies, extras, urls)
    metadata_bytes = pkg_info_files[f"{top_dir}.dist-info/METADATA"]

    root = Path.cwd()
    with tarfile.open(sdist_path, "w:gz") as tf:
        info = tarfile.TarInfo(name=f"{top_dir}/PKG-INFO")
        info.size = len(metadata_bytes)
        tf.addfile(info, io.BytesIO(metadata_bytes))
        for item in sorted(root.rglob("*")):
            if not item.is_file():
                continue
            rel_parts = item.relative_to(root).parts
            if any(part in SKIP_DIRS or part.endswith(".egg-info") for part in rel_parts[:-1]):
                continue
            if item.suffix.lower() in SKIP_SUFFIXES:
                continue
            arcname = f"{top_dir}/{item.relative_to(root).as_posix()}"
            tf.add(item, arcname=arcname)

    return sdist_name
