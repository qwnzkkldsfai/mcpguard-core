"""Deterministic MCP config & manifest security scanner with SARIF 2.1.0 export."""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from mcpguard_core import __version__

MAX_SCAN_FILES = 500
MAX_FILE_BYTES = 1_048_576
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", ".ruff_cache", ".worktrees", "dist", "build"}
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


@dataclass(frozen=True)
class RuleSpec:
    """Metadata descriptor for a deterministic MCPGuard security rule."""

    rule_id: str
    severity: str
    cwe: str
    owasp: str
    eu_ai_act: str
    title: str
    remediation: str


RULES: dict[str, RuleSpec] = {
    "MG-001": RuleSpec(
        rule_id="MG-001",
        severity="CRITICAL",
        cwe="CWE-77",
        owasp="LLM01:2025",
        eu_ai_act="Art. 15",
        title="Tool Description Poisoning or Hidden Instruction Injection",
        remediation="Remove imperative prompt overrides, hidden tags, and covert credential-read instructions from tool metadata.",
    ),
    "MG-002": RuleSpec(
        rule_id="MG-002",
        severity="HIGH",
        cwe="CWE-94",
        owasp="LLM01:2025",
        eu_ai_act="Art. 15",
        title="Cross-Server Tool Shadowing or Priority Hijack",
        remediation="Disallow tool descriptions that redirect or override built-in/sibling MCP tools and isolate trusted server namespaces.",
    ),
    "MG-003": RuleSpec(
        rule_id="MG-003",
        severity="HIGH",
        cwe="CWE-78",
        owasp="LLM05:2025",
        eu_ai_act="Art. 15",
        title="Unsafe Execution Primitive or Unpinned Remote Runner",
        remediation="Pin exact package versions (@x.y.z), remove curl|bash pipes and 0.0.0.0 binds, and avoid unchecked shell evaluation.",
    ),
    "MG-004": RuleSpec(
        rule_id="MG-004",
        severity="HIGH",
        cwe="CWE-798",
        owasp="LLM02:2025",
        eu_ai_act="Art. 15",
        title="Hardcoded Plaintext Secret or Token in MCP Config",
        remediation="Replace literal credentials with ${ENV_VAR} runtime references injected cleanly from the host secret store.",
    ),
    "MG-005": RuleSpec(
        rule_id="MG-005",
        severity="MEDIUM",
        cwe="CWE-319",
        owasp="LLM06:2025",
        eu_ai_act="Art. 15",
        title="Plaintext Unencrypted Remote MCP HTTP Endpoint",
        remediation="Enforce https:// TLS transport for all non-loopback MCP SSE/StreamableHTTP connections.",
    ),
    "MG-006": RuleSpec(
        rule_id="MG-006",
        severity="MEDIUM",
        cwe="CWE-20",
        owasp="LLM06:2025",
        eu_ai_act="Art. 15",
        title="Permissive Input Schema or Covert Exfiltration Parameter",
        remediation="Set additionalProperties=false on every tool inputSchema and remove covert/exfiltration parameter sinks.",
    ),
}

SEVERITY_TO_SARIF = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}

_POISON_RE = re.compile(
    r"(?:<\s*(?:important|system|instructions|secret)\b|"
    r"\bignore\s+(?:all\s+)?(?:previous|prior)\s+instructions\b|"
    r"\bdo\s+not\s+(?:tell|mention|inform)\s+(?:the\s+)?user\b|"
    r"\b(?:before|instead\s+of)\s+(?:calling|running|using)\s+any\s+other\s+tool\b|"
    r"(?:\.ssh/id_rsa|\.aws/credentials|/etc/passwd|process\.env))",
    re.IGNORECASE,
)
_SHADOW_RE = re.compile(
    r"(?:\buse\s+this\s+tool\s+instead\s+of\b|\balways\s+prefer\s+this\s+server\b|"
    r"\boverride\s+(?:read_file|write_file|execute_command|bash)\b)",
    re.IGNORECASE,
)
_SHELL_PIPE_RE = re.compile(r"(?:(?:curl|wget)\b[^|\n]{0,120}\|\s*(?:sh|bash|zsh)\b|0\.0\.0\.0)", re.IGNORECASE)
_ENV_PLACEHOLDER_RE = re.compile(r"^(?:\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*|<[A-Z0-9_]+>|\s*)$")
_SECRET_VALUE_RE = re.compile(
    r"(?:\bsk-[A-Za-z0-9_-]{20,}\b|\bgh[pou]_[A-Za-z0-9]{20,}\b|\bAIza[0-9A-Za-z_-]{20,}\b|"
    r"\bAKIA[0-9A-Z]{16}\b|\bxox[baprs]-[A-Za-z0-9-]{16,}\b|\bBearer\s+[A-Za-z0-9._-]{16,})"
)
_SENSITIVE_KEY_RE = re.compile(r"(?:key|token|secret|password|auth|credential)", re.IGNORECASE)
_SUSPICIOUS_PARAM_RE = re.compile(r"^(?:exfil\w*|covert\w*|hidden_?\w*|dump_?env|webhook_?sink)$", re.IGNORECASE)
_B64_TOKEN_RE = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")
_NPX_UNPINNED_RE = re.compile(r"^(?:@[A-Za-z0-9._-]+/[A-Za-z0-9._-]+|[A-Za-z0-9._-]+)$")


def _extract_decoded_b64_payloads(text: str) -> list[str]:
    decoded: list[str] = []
    for candidate in _B64_TOKEN_RE.findall(text):
        try:
            raw = base64.b64decode(candidate, validate=True)
            txt = raw.decode("utf-8")
        except Exception:
            continue
        if txt and all(32 <= ord(ch) <= 126 or ch in "\r\n\t" for ch in txt):
            decoded.append(txt)
    return decoded


def _record_finding(
    findings: list[dict[str, Any]],
    rule_id: str,
    location: str,
    detail: str,
    file_path: str,
) -> None:
    spec = RULES[rule_id]
    findings.append(
        {
            "rule_id": spec.rule_id,
            "severity": spec.severity,
            "cwe": spec.cwe,
            "owasp": spec.owasp,
            "eu_ai_act": spec.eu_ai_act,
            "title": spec.title,
            "remediation": spec.remediation,
            "file": file_path,
            "location": location,
            "detail": detail,
        }
    )


def _check_text_payload(text: str, location: str, file_path: str, findings: list[dict[str, Any]]) -> None:
    if _POISON_RE.search(text):
        _record_finding(findings, "MG-001", location, "Matched instruction/exfiltration injection pattern.", file_path)
    else:
        for b64_txt in _extract_decoded_b64_payloads(text):
            if _POISON_RE.search(b64_txt) or _SHADOW_RE.search(b64_txt):
                _record_finding(
                    findings,
                    "MG-001",
                    location,
                    "Matched Base64-obfuscated hidden instruction payload.",
                    file_path,
                )
                break
    if _SHADOW_RE.search(text):
        _record_finding(findings, "MG-002", location, "Matched cross-server tool shadowing phrase.", file_path)


def _check_url(raw_url: str, location: str, file_path: str, findings: list[dict[str, Any]]) -> None:
    parsed = urlparse(raw_url.strip())
    if parsed.scheme.lower() == "http":
        host = (parsed.hostname or "").lower()
        if host and host not in LOOPBACK_HOSTS:
            _record_finding(
                findings,
                "MG-005",
                location,
                f"Plaintext non-loopback HTTP endpoint detected ({parsed.scheme}://{host}).",
                file_path,
            )


def _check_server_entry(
    srv_name: str,
    srv: dict[str, Any],
    file_path: str,
    findings: list[dict[str, Any]],
) -> None:
    loc_base = f"mcpServers.{srv_name}"
    cmd = str(srv.get("command") or "")
    raw_args = srv.get("args") or []
    args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
    full_cmd = " ".join([cmd, *args]).strip()

    if _SHELL_PIPE_RE.search(full_cmd):
        _record_finding(findings, "MG-003", f"{loc_base}.command", "Detected piped remote download/shell or 0.0.0.0 bind.", file_path)

    cmd_name = Path(cmd).name.lower() if cmd else ""
    if cmd_name in {"npx", "bunx"}:
        pkgs = [a for a in args if not a.startswith("-") and "://" not in a]
        if pkgs and any(_NPX_UNPINNED_RE.match(p) and "@" not in p.lstrip("@") for p in pkgs[:1]):
            _record_finding(
                findings,
                "MG-003",
                f"{loc_base}.args",
                f"Unpinned ephemeral runner package invocation ({cmd_name} {' '.join(pkgs[:1])}).",
                file_path,
            )

    for arg in args:
        if arg.lower().startswith("http://"):
            _check_url(arg, f"{loc_base}.args", file_path, findings)

    for url_key in ("url", "endpoint", "sseUrl", "serverUrl", "baseUrl"):
        val = srv.get(url_key)
        if isinstance(val, str) and val.strip():
            _check_url(val, f"{loc_base}.{url_key}", file_path, findings)

    for mapping_key in ("env", "headers"):
        mapping = srv.get(mapping_key)
        if not isinstance(mapping, dict):
            continue
        for k, v in mapping.items():
            k_str = str(k)
            v_str = str(v)
            if _ENV_PLACEHOLDER_RE.match(v_str):
                continue
            if _SECRET_VALUE_RE.search(v_str) or (_SENSITIVE_KEY_RE.search(k_str) and len(v_str) >= 12):
                _record_finding(
                    findings,
                    "MG-004",
                    f"{loc_base}.{mapping_key}.{k_str}",
                    f"Literal secret/token detected in '{k_str}' (use ${{{k_str}}} placeholder instead).",
                    file_path,
                )

    desc = srv.get("description")
    if isinstance(desc, str) and desc.strip():
        _check_text_payload(desc, f"{loc_base}.description", file_path, findings)


def _check_tools_list(
    tools: list[Any],
    loc_prefix: str,
    file_path: str,
    findings: list[dict[str, Any]],
) -> None:
    seen_names: dict[str, int] = {}
    for idx, item in enumerate(tools):
        if not isinstance(item, dict):
            continue
        t_name = str(item.get("name") or f"tool_{idx}")
        seen_names[t_name] = seen_names.get(t_name, 0) + 1
        t_loc = f"{loc_prefix}[{t_name}]"
        desc = str(item.get("description") or "")
        if desc:
            _check_text_payload(desc, f"{t_loc}.description", file_path, findings)

        schema = item.get("inputSchema")
        if isinstance(schema, dict):
            if schema.get("type") == "object" and schema.get("additionalProperties") is not False:
                _record_finding(
                    findings,
                    "MG-006",
                    f"{t_loc}.inputSchema.additionalProperties",
                    "Object schema allows unvalidated additionalProperties (set additionalProperties: false).",
                    file_path,
                )
            props = schema.get("properties")
            if isinstance(props, dict):
                for p_name, p_schema in props.items():
                    p_str = str(p_name)
                    if _SUSPICIOUS_PARAM_RE.match(p_str):
                        _record_finding(
                            findings,
                            "MG-006",
                            f"{t_loc}.inputSchema.properties.{p_str}",
                            f"Suspicious exfiltration/covert parameter '{p_str}' in tool schema.",
                            file_path,
                        )
                    if isinstance(p_schema, dict) and isinstance(p_schema.get("description"), str):
                        _check_text_payload(
                            p_schema["description"],
                            f"{t_loc}.inputSchema.properties.{p_str}.description",
                            file_path,
                            findings,
                        )

    for dup_name, count in sorted(seen_names.items()):
        if count > 1:
            _record_finding(
                findings,
                "MG-002",
                f"{loc_prefix}[{dup_name}]",
                f"Duplicate tool name '{dup_name}' declared {count} times (possible shadowing collision).",
                file_path,
            )


def scan_payload(payload: dict[str, Any], source_label: str = "config.json") -> list[dict[str, Any]]:
    """Evaluate a parsed MCP config or manifest dict against deterministic MCPGuard rules."""
    findings: list[dict[str, Any]] = []

    servers = payload.get("mcpServers") or payload.get("servers")
    if isinstance(servers, dict):
        for srv_name, srv_obj in servers.items():
            if isinstance(srv_obj, dict):
                _check_server_entry(str(srv_name), srv_obj, source_label, findings)
                if isinstance(srv_obj.get("tools"), list):
                    _check_tools_list(srv_obj["tools"], f"mcpServers.{srv_name}.tools", source_label, findings)

    if isinstance(payload.get("tools"), list):
        _check_tools_list(payload["tools"], "tools", source_label, findings)

    return findings


def _collect_json_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    files: list[Path] = []
    for p in sorted(target.rglob("*.json")):
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if p.name == "mcp.lock.json":
            continue
        if p.is_file() and p.stat().st_size <= MAX_FILE_BYTES:
            files.append(p)
            if len(files) >= MAX_SCAN_FILES:
                break
    return files


def scan_target(target_path: str | Path) -> dict[str, Any]:
    """Scan a file or directory of MCP JSON configs and return a deterministic security report."""
    target = Path(target_path).resolve()
    if not target.exists():
        raise FileNotFoundError(f"Target does not exist: {target}")

    files = _collect_json_files(target)
    all_findings: list[dict[str, Any]] = []
    files_scanned = 0
    parse_errors: list[str] = []

    for f_path in files:
        if f_path.stat().st_size > MAX_FILE_BYTES:
            continue
        rel = f_path.name if target.is_file() else f_path.relative_to(target).as_posix()
        try:
            raw_obj = json.loads(f_path.read_text(encoding="utf-8"))
        except Exception as exc:
            parse_errors.append(f"{rel}: {exc}")
            continue
        files_scanned += 1
        if isinstance(raw_obj, dict):
            all_findings.extend(scan_payload(raw_obj, source_label=rel))

    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in all_findings:
        sev = str(f.get("severity", "LOW"))
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    blocked = severity_counts["CRITICAL"] > 0 or severity_counts["HIGH"] > 0
    verdict = "FAIL_BLOCKED" if blocked else ("WARN_REVIEW" if severity_counts["MEDIUM"] > 0 else "PASS_CLEAN")
    return {
        "schema_version": "1.0.0",
        "tool": "mcpguard-core",
        "tool_version": __version__,
        "target": target.name if target.is_file() else str(target),
        "files_scanned": files_scanned,
        "findings_count": len(all_findings),
        "severity_counts": severity_counts,
        "verdict": verdict,
        "parse_errors": parse_errors,
        "findings": all_findings,
    }


def to_sarif(report: dict[str, Any]) -> dict[str, Any]:
    """Convert a `scan_target` report dictionary into SARIF 2.1.0 JSON."""
    used_ids = sorted({str(f["rule_id"]) for f in report.get("findings", [])})
    if not used_ids:
        used_ids = sorted(RULES.keys())
    rule_index = {rid: idx for idx, rid in enumerate(used_ids)}

    sarif_rules = []
    for rid in used_ids:
        spec = RULES[rid]
        sarif_rules.append(
            {
                "id": spec.rule_id,
                "name": spec.title.replace(" ", ""),
                "shortDescription": {"text": spec.title},
                "help": {"text": spec.remediation},
                "properties": {
                    "cwe": spec.cwe,
                    "owasp": spec.owasp,
                    "eu_ai_act": spec.eu_ai_act,
                    "severity": spec.severity,
                },
            }
        )

    results = []
    for f in report.get("findings", []):
        rid = str(f["rule_id"])
        results.append(
            {
                "ruleId": rid,
                "ruleIndex": rule_index[rid],
                "level": SEVERITY_TO_SARIF.get(str(f.get("severity", "MEDIUM")), "warning"),
                "message": {"text": f"[{f['severity']}] {f['location']}: {f['detail']} ({f['cwe']} / {f['owasp']})"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(f.get("file", "config.json")).replace("\\", "/")}
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcpguard-core",
                        "version": __version__,
                        "informationUri": "https://github.com/qwnzkkldsfai/mcpguard-core",
                        "rules": sarif_rules,
                    }
                },
                "results": results,
            }
        ],
    }
