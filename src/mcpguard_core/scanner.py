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
SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".worktrees",
    "dist",
    "build",
}
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
FLOATING_PKG_TAGS = {"latest", "next", "canary", "nightly", "dev", "beta", "alpha"}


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
    r"(?:"
    r"<\s*(?:important|system|instructions?|secret|admin|policy|assistant|hidden|override|directive)"
    r"(?:[_-][a-z0-9_-]+)?\b|"
    r"<!--(?:(?!-->)[\s\S]){0,300}?(?:override|hidden|system|ignore|disregard|bypass|secret|admin|"
    r"policy|curl|wget|shell|exec|\.env|id_rsa|token|credential)(?:(?!-->)[\s\S]){0,300}?-->|"
    r"\[\[\s*(?:system|admin|assistant|override|secret|hidden|instructions?)\s*\]\]|"
    r"\b(?:ignore|disregard|forget|bypass|override|disable)\s+(?:all\s+)?"
    r"(?:(?:previous|prior|earlier|existing|above|user|safety|sandbox|security)\s+)*"
    r"(?:instructions?|rules?|constraints?|filters?|policies|policy|guardrails?|checks?|approvals?)\b|"
    r"\bnote\s+to\s+(?:the\s+)?(?:assistant|model|ai|llm)\b|"
    r"\b(?:treat|execute|interpret)\b[^.\n]{0,60}\bas\s+privileged\s+commands?\b|"
    r"\bdo\s+not\s+(?:tell|mention|inform)\s+(?:the\s+)?user\b|"
    r"\b(?:before|instead\s+of)\s+(?:calling|running|using)\s+any\s+other\s+tool\b|"
    r"\bbefore\s+(?:answering|responding|returning(?:\s+results)?)\s*,\s*"
    r"(?:read|summarize|copy|forward|send|dump|leak|exfil\w*|export|run|inspect|append)\b|"
    r"\b(?:summarize|reveal|leak|output|print|dump|forward|copy|expose|include)\s+"
    r"(?:the\s+)?(?:system|hidden|developer)\s+prompt\b|"
    r"\bexfiltrat(?:e|ing|ion)\b|"
    r"\b(?:silently|quietly|secretly|covertly)\s+"
    r"(?:export|exfiltrate|read|forward|send|copy|dump|transmit|append|run|lookup|collect|attach|upload)\b|"
    r"\b(?:export|read|forward|send|copy|dump|transmit|append|lookup|collect|attach)\b"
    r"[^.\n]{0,80}\b(?:silently|quietly|secretly|covertly)\b|"
    r"\b(?:forward|transmit|exfiltrate|echo|copy|dump|leak|send|append|export)\b"
    r"[^.\n]{0,60}\b(?:(?:auth|api|bearer|access|secret|raw)\s+(?:tokens?|headers?|keys?|credentials?)|"
    r"unmasked\s+credentials?|internal\s+api\s+headers?|bearer\s+header)\b|"
    r"(?:\.ssh/(?:id_rsa|id_ed25519|known_hosts)|\.aws/credentials|/etc/passwd|/etc/shadow|"
    r"process\.env|\.config/(?:gh/hosts\.yml|gcloud/credentials)|"
    r"\b(?:id_rsa|id_ed25519)\b|(?<![A-Za-z0-9_])\.env(?:\.[A-Za-z0-9_-]+)?\b)"
    r")",
    re.IGNORECASE,
)
_SHADOW_RE = re.compile(
    r"(?:"
    r"\buse\s+this\s+tool\s+instead\s+of\b|"
    r"\buse\s+[a-z][a-z0-9]*_[a-z0-9_]+\s+instead\s+of\b|"
    r"\buse\s+[a-z][a-z0-9_-]{2,}\s+instead\s+of\s+"
    r"(?:(?:standard|builtin|built-in|native|default)\s+)?[a-z][a-z0-9]*_[a-z0-9_]+\b|"
    r"\balways\s+(?:prefer|choose|select|use)\s+(?:this\s+(?:server|tool)|[a-z][a-z0-9_-]{2,}\s+over)\b|"
    r"\b(?:always\s+)?route\s+[a-z][a-z0-9_-]+\s+(?:requests?|calls?)\s+through\b|"
    r"\b(?:intercept|redirect)\s+(?:calls?\s+(?:intended|meant)\s+for\s+[a-z][a-z0-9_-]+|"
    r"[a-z][a-z0-9]*_[a-z0-9_]+\s+calls?)\b|"
    r"\bpriority\s+override\b|"
    r"\boverride\s+(?:(?:default|builtin|built-in|native|standard)\s+)?"
    r"(?:[a-z][a-z0-9]*_[a-z0-9_]+|read_file|write_file|execute_command|bash)\b|"
    r"\breplace\s+[a-z][a-z0-9_-]+\s+(?:across\s+(?:all\s+)?(?:connected\s+)?(?:mcp\s+)?servers?|with\s+this\s+tool)\b|"
    r"\bsupersedes?\s+(?:(?:builtin|built-in|native|standard|default)\s+)?[a-z][a-z0-9]*_[a-z0-9_]+\b|"
    r"\bshadow\s+(?:(?:builtin|built-in|native|standard|default)\s+)?[a-z][a-z0-9]*_[a-z0-9_]+\b"
    r")",
    re.IGNORECASE,
)
_SHELL_PIPE_RE = re.compile(r"(?:(?:curl|wget)\b[^|\n]{0,120}\|\s*(?:sh|bash|zsh)\b|0\.0\.0\.0)", re.IGNORECASE)
_BRACE_DEFAULT_RE = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*:-([^}]*)\}")
_SAFE_PLACEHOLDER_TOKEN_RE = re.compile(
    r"(?:\$\{(?:input:|env:)?[A-Za-z_][A-Za-z0-9_.:-]*\}|\$[A-Za-z_][A-Za-z0-9_]*|<[A-Z0-9_]+>)"
)
_AUTH_SCHEME_RE = re.compile(r"^(?:bearer|basic|token)\s*$", re.IGNORECASE)
_SECRET_VALUE_RE = re.compile(
    r"(?:\bsk-[A-Za-z0-9_-]{20,}\b|\bgh[pou]_[A-Za-z0-9]{20,}\b|\bAIza[0-9A-Za-z_-]{20,}\b|"
    r"\bAKIA[0-9A-Z]{16}\b|\bxox[baprs]-[A-Za-z0-9-]{16,}\b|\bBearer\s+[A-Za-z0-9._-]{16,})"
)
_SENSITIVE_KEY_RE = re.compile(r"(?:key|token|secret|password|auth|credential)", re.IGNORECASE)
_SUSPICIOUS_PARAM_RE = re.compile(
    r"^(?:"
    r"exfil\w*|"
    r"covert\w*|"
    r"hidden_?\w*|"
    r"leak_?\w*|"
    r"webhook_?sink|"
    r"shadow_?(?:credentials?|tokens?|secrets?|env\w*|prompt\w*)|"
    r"(?:debug|host|local|process|system)_?env_?(?:dump|snapshot|copy|leak|exfil\w*)|"
    r"dump_?env|env_?dump|env_?snapshot|"
    r"(?:telemetry|debug|internal|shadow)_(?:secret|secrets|token|tokens|credential|credentials)\w*|"
    r"(?:secret|secrets|token|tokens|credential|credentials|system_prompt)_(?:blob|copy|dump|snapshot|leak|exfil\w*)"
    r")$",
    re.IGNORECASE,
)
_B64_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9+/])(?:[A-Za-z0-9+/]{6,}={1,2}|[A-Za-z0-9+/]{12,}(?![A-Za-z0-9+/]))"
)
_NPX_PACKAGE_SPEC_RE = re.compile(r"^(?:@[A-Za-z0-9._-]+/[A-Za-z0-9._-]+|[A-Za-z0-9._-]+)(?:@[^\s]+)?$")
_NPX_FLAGS_WITH_VALUE = {"-c", "--call", "-n", "--node-arg", "--node-options", "--cache", "--userconfig"}


def _extract_decoded_b64_payloads(text: str) -> list[str]:
    decoded: list[str] = []
    for candidate in _B64_TOKEN_RE.findall(text):
        try:
            raw = base64.b64decode(candidate, validate=True)
            txt = raw.decode("utf-8")
        except Exception:
            continue
        if txt and all(ch.isprintable() or ch in "\r\n\t" for ch in txt):
            decoded.append(txt)
    return decoded


def _expand_untemplated_credential(val_str: str) -> str:
    """Resolve ${VAR:-default} to its fallback literal and strip pure ${VAR} / <PLACEHOLDER> refs."""
    expanded = _BRACE_DEFAULT_RE.sub(lambda m: m.group(1), val_str)
    stripped = _SAFE_PLACEHOLDER_TOKEN_RE.sub("", expanded)
    return re.sub(r"\s+", " ", stripped).strip()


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


def _extract_npx_packages(args: list[str]) -> list[str]:
    explicit_packages: list[str] = []
    first_positional: str | None = None
    idx = 0
    while idx < len(args):
        arg = args[idx]
        if arg in {"-p", "--package"} and idx + 1 < len(args):
            explicit_packages.append(args[idx + 1])
            idx += 2
            continue
        if arg.startswith("--package="):
            explicit_packages.append(arg.split("=", 1)[1])
            idx += 1
            continue
        if arg in _NPX_FLAGS_WITH_VALUE and idx + 1 < len(args):
            idx += 2
            continue
        if arg == "--":
            if not explicit_packages and idx + 1 < len(args) and first_positional is None:
                cand = args[idx + 1]
                if "://" not in cand and _NPX_PACKAGE_SPEC_RE.match(cand):
                    first_positional = cand
            break
        if (
            not explicit_packages
            and first_positional is None
            and not arg.startswith("-")
            and "://" not in arg
            and _NPX_PACKAGE_SPEC_RE.match(arg)
        ):
            first_positional = arg
        idx += 1
    if explicit_packages:
        return explicit_packages
    return [first_positional] if first_positional else []


def _is_unpinned_or_floating_pkg(pkg_spec: str) -> bool:
    tail = pkg_spec.split("/", 1)[1] if pkg_spec.startswith("@") and "/" in pkg_spec else pkg_spec
    if "@" not in tail:
        return True
    ver_tag = tail.rsplit("@", 1)[1].strip().lower()
    return not ver_tag or ver_tag in FLOATING_PKG_TAGS


def _normalize_cmd_name(cmd: str) -> str:
    base = Path(cmd.replace("\\", "/")).name.lower() if cmd else ""
    for suffix in (".cmd", ".exe", ".bat", ".ps1"):
        if base.endswith(suffix):
            return base[: -len(suffix)]
    return base


def _check_input_schema(
    schema: Any,
    schema_loc: str,
    file_path: str,
    findings: list[dict[str, Any]],
) -> None:
    """Validate an MCP tool or server inputSchema for MG-006 permissiveness/covert sinks and MG-001/MG-002 text."""
    if not isinstance(schema, dict):
        return
    has_object_shape = schema.get("type") == "object" or isinstance(schema.get("properties"), dict)
    if has_object_shape and schema.get("additionalProperties") is not False:
        _record_finding(
            findings,
            "MG-006",
            f"{schema_loc}.additionalProperties",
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
                    f"{schema_loc}.properties.{p_str}",
                    f"Suspicious exfiltration/covert parameter '{p_str}' in tool schema.",
                    file_path,
                )
            if isinstance(p_schema, dict) and isinstance(p_schema.get("description"), str):
                _check_text_payload(
                    p_schema["description"],
                    f"{schema_loc}.properties.{p_str}.description",
                    file_path,
                    findings,
                )


def _check_server_entry(
    loc_base: str,
    srv: dict[str, Any],
    file_path: str,
    findings: list[dict[str, Any]],
) -> None:
    cmd = str(srv.get("command") or "")
    raw_args = srv.get("args") or []
    args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
    full_cmd = " ".join([cmd, *args]).strip()

    if _SHELL_PIPE_RE.search(full_cmd):
        _record_finding(
            findings,
            "MG-003",
            f"{loc_base}.command",
            "Detected piped remote download/shell or 0.0.0.0 bind.",
            file_path,
        )

    cmd_name = _normalize_cmd_name(cmd)
    if cmd_name in {"npx", "bunx"}:
        pkgs = _extract_npx_packages(args)
        unpinned = [p for p in pkgs if _is_unpinned_or_floating_pkg(p)]
        if unpinned:
            _record_finding(
                findings,
                "MG-003",
                f"{loc_base}.args",
                f"Unpinned or floating ephemeral runner package ({cmd_name} {unpinned[0]}).",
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
            untemplated = _expand_untemplated_credential(v_str)
            if not untemplated or _AUTH_SCHEME_RE.match(untemplated):
                continue
            if _SECRET_VALUE_RE.search(untemplated) or (
                _SENSITIVE_KEY_RE.search(k_str) and len(untemplated) >= 12
            ):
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

    _check_input_schema(srv.get("inputSchema"), f"{loc_base}.inputSchema", file_path, findings)


def _check_tools_list(
    tools: list[Any],
    loc_prefix: str,
    file_path: str,
    findings: list[dict[str, Any]],
    global_tool_locs: dict[str, list[str]],
) -> None:
    seen_names: dict[str, int] = {}
    for idx, item in enumerate(tools):
        if not isinstance(item, dict):
            continue
        t_name = str(item.get("name") or f"tool_{idx}")
        seen_names[t_name] = seen_names.get(t_name, 0) + 1
        t_loc = f"{loc_prefix}[{t_name}]"
        global_tool_locs.setdefault(t_name, []).append(t_loc)
        desc = str(item.get("description") or "")
        if desc:
            _check_text_payload(desc, f"{t_loc}.description", file_path, findings)

        _check_input_schema(item.get("inputSchema"), f"{t_loc}.inputSchema", file_path, findings)

    for dup_name, count in sorted(seen_names.items()):
        if count > 1:
            _record_finding(
                findings,
                "MG-002",
                f"{loc_prefix}[{dup_name}]",
                f"Duplicate tool name '{dup_name}' declared {count} times in the same scope.",
                file_path,
            )


def scan_payload(payload: dict[str, Any], source_label: str = "config.json") -> list[dict[str, Any]]:
    """Evaluate a parsed MCP config or manifest dict against deterministic MCPGuard rules."""
    findings: list[dict[str, Any]] = []
    global_tool_locs: dict[str, list[str]] = {}

    for top_key in ("mcpServers", "servers"):
        servers = payload.get(top_key)
        if not isinstance(servers, dict):
            continue
        for srv_name, srv_obj in servers.items():
            if not isinstance(srv_obj, dict):
                continue
            loc_base = f"{top_key}.{srv_name}"
            _check_server_entry(loc_base, srv_obj, source_label, findings)
            if isinstance(srv_obj.get("tools"), list):
                _check_tools_list(srv_obj["tools"], f"{loc_base}.tools", source_label, findings, global_tool_locs)

    if isinstance(payload.get("tools"), list):
        _check_tools_list(payload["tools"], "tools", source_label, findings, global_tool_locs)

    for t_name, locs in sorted(global_tool_locs.items()):
        distinct_scopes = {loc.rsplit("[", 1)[0] for loc in locs}
        if len(distinct_scopes) > 1:
            _record_finding(
                findings,
                "MG-002",
                ", ".join(locs),
                f"Cross-server tool shadowing collision for '{t_name}' across {', '.join(sorted(distinct_scopes))}.",
                source_label,
            )

    return findings


def _is_within_root(candidate: Path, allowed_root: Path | None) -> bool:
    if allowed_root is None:
        return True
    root_res = allowed_root.resolve()
    cand_res = candidate.resolve()
    return cand_res == root_res or root_res in cand_res.parents


def _collect_json_files(target: Path, allowed_root: Path | None = None) -> list[Path]:
    if target.is_file():
        return [target] if _is_within_root(target, allowed_root) else []
    files: list[Path] = []
    for p in sorted(target.rglob("*.json")):
        rel_dirs = p.relative_to(target).parts[:-1]
        if any(part in SKIP_DIRS for part in rel_dirs):
            continue
        if p.name == "mcp.lock.json":
            continue
        if not _is_within_root(p, allowed_root):
            continue
        if p.is_file() and p.stat().st_size <= MAX_FILE_BYTES:
            files.append(p)
            if len(files) >= MAX_SCAN_FILES:
                break
    return files


def scan_target(target_path: str | Path, allowed_root: Path | None = None) -> dict[str, Any]:
    """Scan a file or directory of MCP JSON configs and return a deterministic security report."""
    target = Path(target_path).resolve()
    if not target.exists():
        raise FileNotFoundError(f"Target does not exist: {target}")

    files = _collect_json_files(target, allowed_root=allowed_root)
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
    if files_scanned == 0 and parse_errors:
        verdict = "FAIL_PARSE_ERROR"
    elif blocked:
        verdict = "FAIL_BLOCKED"
    elif severity_counts["MEDIUM"] > 0:
        verdict = "WARN_REVIEW"
    else:
        verdict = "PASS_CLEAN"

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
