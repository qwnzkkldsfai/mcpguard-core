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
SKIP_FILES = {
    "audit_receipt.json",
    ".ds_store",
    "thumbs.db",
    "desktop.ini",
}
SKIP_SUFFIXES = {".pyc", ".pyo", ".pyd", ".bak", ".orig", ".tmp"}


def _should_skip_item(item: Path, base: Path) -> bool:
    """Return True if an artifact/cache/junk path should be excluded from distribution archives."""
    rel_parts = item.relative_to(base).parts
    if any(part in SKIP_DIRS or part.endswith(".egg-info") for part in rel_parts):
        return True
    name_low = item.name.lower()
    if name_low in SKIP_FILES or name_low.endswith(".audit_receipt.json"):
        return True
    return item.suffix.lower() in SKIP_SUFFIXES


def _normalize_md_body(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n").strip("\n")


def _extra_meta_fields_and_body() -> tuple[list[str], str]:
    data = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))
    proj = data["project"]
    headers: list[str] = []

    authors = proj.get("authors", [])
    if isinstance(authors, list):
        author_names: list[str] = []
        author_emails: list[str] = []
        for entry in authors:
            if not isinstance(entry, dict):
                continue
            author_name = str(entry.get("name", "")).strip()
            author_email = str(entry.get("email", "")).strip()
            if author_name and author_email:
                author_emails.append(f"{author_name} <{author_email}>")
            elif author_name:
                author_names.append(author_name)
            elif author_email:
                author_emails.append(author_email)
        if author_names:
            headers.append(f"Author: {', '.join(author_names)}")
        if author_emails:
            headers.append(f"Author-email: {', '.join(author_emails)}")

    keywords_raw = proj.get("keywords", [])
    if isinstance(keywords_raw, list):
        keywords = [str(k).strip() for k in keywords_raw if str(k).strip()]
    elif isinstance(keywords_raw, str):
        keywords = [k.strip() for k in keywords_raw.split(",") if k.strip()]
    else:
        keywords = []
    if keywords:
        headers.append(f"Keywords: {','.join(keywords)}")

    classifiers = proj.get("classifiers", [])
    if isinstance(classifiers, list):
        for clf in classifiers:
            clf_str = str(clf).strip()
            if clf_str:
                headers.append(f"Classifier: {clf_str}")

    readme_spec = proj.get("readme")
    readme_text = ""
    content_type = ""
    if isinstance(readme_spec, str):
        readme_path = Path(readme_spec)
        if readme_path.is_file():
            readme_text = _normalize_md_body(readme_path.read_text(encoding="utf-8"))
        suffix = readme_path.suffix.lower()
        if suffix in {".md", ".markdown"}:
            content_type = "text/markdown; charset=UTF-8"
        elif suffix == ".rst":
            content_type = "text/x-rst; charset=UTF-8"
        elif suffix == ".txt":
            content_type = "text/plain; charset=UTF-8"
    elif isinstance(readme_spec, dict):
        if "file" in readme_spec:
            readme_path = Path(str(readme_spec["file"]))
            if readme_path.is_file():
                readme_text = _normalize_md_body(readme_path.read_text(encoding="utf-8"))
        elif "text" in readme_spec:
            readme_text = _normalize_md_body(str(readme_spec["text"]))
        raw_ct = str(readme_spec.get("content-type", "text/markdown")).strip()
        content_type = raw_ct if "charset=" in raw_ct.lower() else f"{raw_ct}; charset=UTF-8"

    if readme_text and content_type:
        headers.append(f"Description-Content-Type: {content_type}")

    return headers, readme_text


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
    extra_headers, readme_body = _extra_meta_fields_and_body()
    meta_lines.extend(extra_headers)
    metadata = "\n".join(meta_lines) + ("\n\n" + readme_body + "\n" if readme_body else "\n")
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
        if not p.is_file() or _should_skip_item(p, Path("src")):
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
            if not item.is_file() or _should_skip_item(item, root):
                continue
            arcname = f"{top_dir}/{item.relative_to(root).as_posix()}"
            tf.add(item, arcname=arcname)

    return sdist_name
