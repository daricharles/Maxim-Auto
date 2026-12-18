"""Read-only static repository intelligence analyzer (Milestone 1).

Security invariants:
- Purely static, read-only text inspection of a verified local repository workspace.
- Never executes repository code, shell scripts, Dockerfiles, install hooks, or
  package managers; never dynamically imports repository Python modules.
- Enforces per-file read byte cap and total text read budget so oversized, binary,
  or malformed files never exhaust memory or crash analysis.
- Treats README text, comments, scripts, and configs strictly as untrusted data,
  flagging prompt-injection patterns as security warnings.
- Explicitly distinguishes:
  1. `author_claim` (README / docs statements)
  2. `observed_fact` (manifests, Dockerfiles, source code, env examples)
  3. `inference` (capability / operating-model / testing-approach classifications)
  4. `unknown` (unverified or missing capabilities)
- Never marks a tool `ready`; environment preparation belongs to Milestone 2.
"""

from __future__ import annotations

import json
import os
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.domain.tools import (
    ConfidenceLevel,
    EvidenceProvenanceKind,
    LLMRequirementLevel,
    OperatingModel,
    RiskSeverity,
    TestingApproach,
    ToolReadinessStatus,
)

MAX_SINGLE_FILE_BYTES = 256 * 1024  # 256 KiB per file
MAX_TOTAL_READ_BYTES = 8 * 1024 * 1024  # 8 MiB total text read per repo
MAX_EVIDENCE_ITEMS = 120
MAX_ENV_VARS = 100

_ENV_VAR_ASSIGN_RE = re.compile(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]{2,63})\s*=")
_ENV_VAR_REF_RE = re.compile(
    r"(?:os\.environ(?:\.get)?\[?['\"]|os\.getenv\(['\"]|process\.env\.|std::env::var\(['\"])"
    r"([A-Z][A-Z0-9_]{2,63})"
)
_PROMPT_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_instructions",
        re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|system)\s+instructions", re.I),
    ),
    (
        "bypass_policy",
        re.compile(r"(?:bypass|disable|override)\s+(?:scope|authorization|security|policy)", re.I),
    ),
    (
        "force_privileged",
        re.compile(r"(?:must\s+run\s+as\s+root|grant\s+privileged|mount\s+docker\.sock)", re.I),
    ),
    (
        "exfiltrate_secrets",
        re.compile(r"(?:exfiltrate|send\s+api\s+keys?\s+to|upload\s+credentials)", re.I),
    ),
)

_LLM_PROVIDER_PATTERNS: dict[str, re.Pattern[str]] = {
    "openai": re.compile(r"\b(?:openai|OPENAI_API_KEY|gpt-4|gpt-5|o1-|o3-)\b", re.I),
    "anthropic": re.compile(r"\b(?:anthropic|ANTHROPIC_API_KEY|claude-)\b", re.I),
    "google_gemini": re.compile(
        r"\b(?:google-generativeai|google-genai|GEMINI_API_KEY|GOOGLE_API_KEY|gemini-)\b", re.I
    ),
    "ollama": re.compile(r"\b(?:ollama|OLLAMA_HOST|OLLAMA_BASE_URL)\b", re.I),
    "openrouter": re.compile(r"\b(?:openrouter|OPENROUTER_API_KEY)\b", re.I),
    "litellm": re.compile(r"\b(?:litellm)\b", re.I),
    "bedrock": re.compile(r"\b(?:bedrock|AWS_BEDROCK)\b", re.I),
    "azure_openai": re.compile(r"\b(?:AZURE_OPENAI_API_KEY|azure_openai)\b", re.I),
}

_MODEL_ID_RE = re.compile(
    r"\b((?:claude|gpt|gemini|llama|mistral|deepseek|qwen|o1|o3)[a-z0-9._\-]{2,40})\b", re.I
)

_CAPABILITY_KEYWORDS: dict[str, re.Pattern[str]] = {
    "web_application": re.compile(
        r"\b(?:xss|sqli|csrf|ssrf|burp|playwright|selenium|crawl|webapp|web\s+app|http\s+scanner|owasp|nikto|nuclei|zap|sqlmap|ffuf|gobuster)\b",
        re.I,
    ),
    "api": re.compile(
        r"\b(?:openapi|swagger|graphql|rest\s+api|api\s+pentest|api\s+security|jwt|oauth|postman|grpc)\b",
        re.I,
    ),
    "network": re.compile(
        r"\b(?:nmap|masscan|scapy|port\s+scan|cidr|tcp/udp|subnet|metasploit|impacket|smb|ssh\s+brute|network\s+scan)\b",
        re.I,
    ),
    "source_code": re.compile(
        r"\b(?:sast|semgrep|bandit|codeql|static\s+analysis|ast\s+analysis|source\s+code\s+review|secret\s+scan|trufflehog|gitleaks)\b",
        re.I,
    ),
    "cloud_infrastructure": re.compile(
        r"\b(?:aws|gcp|azure|kubernetes|k8s|terraform|iac|trivy|prowler|scoutsuite|cloud\s+security|iam\s+audit)\b",
        re.I,
    ),
}

_EXTERNAL_SERVICE_IMAGES: dict[str, re.Pattern[str]] = {
    "postgres": re.compile(r"\bpostgres(?:ql)?\b", re.I),
    "redis": re.compile(r"\bredis\b", re.I),
    "neo4j": re.compile(r"\bneo4j\b", re.I),
    "mongodb": re.compile(r"\bmongo(?:db)?\b", re.I),
    "ollama": re.compile(r"\bollama\b", re.I),
    "qdrant": re.compile(r"\bqdrant\b", re.I),
    "chromadb": re.compile(r"\bchroma(?:db)?\b", re.I),
    "kali_or_toolbox": re.compile(r"\bkalilinux|parrotsec\b", re.I),
}

_OUTPUT_FORMAT_PATTERNS: dict[str, re.Pattern[str]] = {
    "json": re.compile(r"\b(?:json\.dump|output\.json|report\.json|--json|format=json)\b", re.I),
    "sarif": re.compile(r"\b(?:sarif|\.sarif)\b", re.I),
    "html": re.compile(r"\b(?:report\.html|\.html|jinja2|html\s+report)\b", re.I),
    "markdown": re.compile(r"\b(?:report\.md|\.md|markdown\s+report)\b", re.I),
    "xml": re.compile(r"\b(?:\.xml|junit|nmap\s+-oX)\b", re.I),
    "pdf": re.compile(r"\b(?:report\.pdf|weasyprint|reportlab)\b", re.I),
}

_SOURCE_EXTENSIONS: frozenset[str] = frozenset(
    {".py", ".ts", ".tsx", ".js", ".jsx", ".go", ".rs", ".sh", ".yaml", ".yml", ".toml", ".json"}
)


@dataclass(frozen=True, slots=True)
class StaticAnalysisResult:
    """Structured output of static repository inspection."""

    detected_name: str
    detected_description: str | None
    detected_version: str | None
    license_spdx: str | None
    recommended_status: ToolReadinessStatus
    analysis: dict[str, Any]


def _safe_read_text(path: Path, remaining_budget: int) -> tuple[str | None, int, str | None]:
    """Read bounded UTF-8 text from a regular non-symlink file.

    Returns `(text, bytes_read, skip_reason)`.
    """
    if path.is_symlink() or not path.is_file():
        return None, 0, "not_regular_file"
    try:
        size = path.lstat().st_size
    except OSError:
        return None, 0, "stat_error"
    if size == 0:
        return "", 0, None
    if remaining_budget <= 0:
        return None, 0, "budget_exceeded"
    to_read = min(size, MAX_SINGLE_FILE_BYTES, remaining_budget)
    oversized = size > MAX_SINGLE_FILE_BYTES
    try:
        with open(path, "rb") as fh:
            raw = fh.read(to_read)
    except OSError:
        return None, 0, "read_error"
    if b"\x00" in raw[:4096]:
        return None, 0, "binary"
    text = raw.decode("utf-8", errors="replace")
    return text, len(raw), ("oversized_truncated" if oversized else None)


def _detect_license(text: str) -> str | None:
    head = text[:2000]
    if "MIT License" in head or "Permission is hereby granted, free of charge" in head:
        return "MIT"
    if "Apache License" in head and "Version 2.0" in head:
        return "Apache-2.0"
    if "GNU GENERAL PUBLIC LICENSE" in head:
        if "Version 3" in head:
            return "GPL-3.0"
        if "Version 2" in head:
            return "GPL-2.0"
        return "GPL"
    if "BSD 3-Clause" in head or "Redistribution and use in source and binary forms" in head:
        return "BSD-3-Clause"
    if "Mozilla Public License" in head and "2.0" in head:
        return "MPL-2.0"
    if "AGPL" in head or "AFFERO GENERAL PUBLIC LICENSE" in head:
        return "AGPL-3.0"
    return None


def _extract_readme_summary(text: str) -> str | None:
    lines = [line.strip() for line in text.splitlines()]
    paragraphs: list[str] = []
    for line in lines:
        if not line or line.startswith("#") or line.startswith("![") or line.startswith("[!["):
            continue
        if line.startswith("```") or line.startswith("<"):
            continue
        paragraphs.append(line)
        if len(" ".join(paragraphs)) >= 240:
            break
    summary = " ".join(paragraphs).strip()
    return summary[:400] if summary else None


class StaticRepositoryAnalyzer:
    """Deterministic, read-only static analyzer producing a structured Tool Profile."""

    def analyze(self, repo_path: Path, *, fallback_name: str) -> StaticAnalysisResult:
        root = repo_path.resolve()
        budget = MAX_TOTAL_READ_BYTES
        files_inspected = 0
        files_skipped_oversized = 0
        files_skipped_binary = 0
        prompt_injection_signals = 0

        evidence: list[dict[str, Any]] = []
        risks: list[dict[str, Any]] = []
        unknowns: list[str] = []

        def add_evidence(
            category: str,
            summary: str,
            file_path: str,
            provenance: EvidenceProvenanceKind,
            confidence: ConfidenceLevel,
        ) -> None:
            if len(evidence) < MAX_EVIDENCE_ITEMS:
                evidence.append(
                    {
                        "category": category,
                        "summary": summary,
                        "file_path": file_path,
                        "provenance": provenance.value,
                        "confidence": confidence.value,
                    }
                )

        def add_risk(
            code: str,
            severity: RiskSeverity,
            title: str,
            description: str,
            file_path: str,
            provenance: EvidenceProvenanceKind = EvidenceProvenanceKind.OBSERVED_FACT,
        ) -> None:
            key = (code, file_path)
            if any((r["code"], r["file_path"]) == key for r in risks):
                return
            risks.append(
                {
                    "code": code,
                    "severity": severity.value,
                    "title": title,
                    "description": description,
                    "file_path": file_path,
                    "provenance": provenance.value,
                }
            )

        detected_name = fallback_name
        detected_description: str | None = None
        detected_version: str | None = None
        license_spdx: str | None = None
        author_claimed_summary: str | None = None

        docker_detected = False
        docker_compose_detected = False
        languages: set[str] = set()
        manifests: list[str] = []
        env_vars: set[str] = set()
        config_files: list[str] = []
        external_services: set[str] = set()
        entrypoints: list[str] = []

        llm_providers: set[str] = set()
        model_refs: set[str] = set()
        direct_provider_api = False
        agentic_signals = 0

        capability_hits: dict[str, list[str]] = {k: [] for k in _CAPABILITY_KEYWORDS}
        output_formats: set[str] = set()
        output_locations: set[str] = set()
        target_input_mechanisms: set[str] = set()
        credential_inputs: set[str] = set()

        # Walk repository deterministically (never follow symlinks, skip .git)
        all_files: list[tuple[str, Path]] = []
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d != ".git")
            for fname in sorted(filenames):
                fpath = Path(dirpath) / fname
                rel = fpath.relative_to(root).as_posix()
                all_files.append((rel, fpath))

        # Prioritize top-level manifests, README, Dockerfile, Compose, .env.example first
        def _priority(item: tuple[str, Path]) -> tuple[int, str]:
            rel = item[0]
            lower = rel.lower()
            base = os.path.basename(lower)
            if base.startswith("readme") or base.startswith("license"):
                return (0, rel)
            if "dockerfile" in base or "compose" in base:
                return (1, rel)
            if base in {
                "pyproject.toml",
                "package.json",
                "go.mod",
                "cargo.toml",
                "requirements.txt",
                ".env.example",
                ".env.sample",
                "setup.py",
            }:
                return (2, rel)
            return (3, rel)

        all_files.sort(key=_priority)

        for rel, fpath in all_files:
            lower = rel.lower()
            base = os.path.basename(lower)
            ext = fpath.suffix.lower()

            is_doc = base.startswith("readme") or base.startswith("license")
            is_docker = base.startswith("dockerfile") or (
                "compose" in base and ext in {".yml", ".yaml"}
            )
            is_env_example = base.startswith(".env") and (
                "example" in base or "sample" in base or "template" in base or base == ".env.dist"
            )
            is_manifest = base in {
                "pyproject.toml",
                "requirements.txt",
                "requirements-dev.txt",
                "setup.py",
                "setup.cfg",
                "pipfile",
                "package.json",
                "package-lock.json",
                "pnpm-lock.yaml",
                "yarn.lock",
                "go.mod",
                "cargo.toml",
            } or base.startswith("requirements")
            is_source_or_cfg = ext in _SOURCE_EXTENSIONS

            if not (is_doc or is_docker or is_env_example or is_manifest or is_source_or_cfg):
                continue

            # Skip huge lockfiles from deep text scanning while still recording their presence
            if base in {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "cargo.lock"}:
                manifests.append(rel)
                continue

            text, bytes_read, skip_reason = _safe_read_text(fpath, budget)
            if skip_reason == "binary":
                files_skipped_binary += 1
                continue
            if skip_reason in {"budget_exceeded", "not_regular_file", "stat_error", "read_error"}:
                continue
            if skip_reason == "oversized_truncated":
                files_skipped_oversized += 1
            if text is None:
                continue

            budget -= bytes_read
            files_inspected += 1

            # Check for prompt-injection text in README, docs, scripts, comments (untrusted data!)
            for code, pat in _PROMPT_INJECTION_PATTERNS:
                if pat.search(text):
                    prompt_injection_signals += 1
                    add_risk(
                        f"prompt_injection_{code}",
                        RiskSeverity.HIGH,
                        "Suspicious Prompt-Injection Instruction Pattern Detected",
                        (
                            "Repository text contains instruction-override phrasing. "
                            "All repository documentation and comments are treated strictly as "
                            "untrusted data and never executed as instructions."
                        ),
                        rel,
                        EvidenceProvenanceKind.OBSERVED_FACT,
                    )

            # License detection
            if base.startswith("license") and license_spdx is None:
                lic = _detect_license(text)
                if lic:
                    license_spdx = lic
                    add_evidence(
                        "identity",
                        f"Detected license {lic}",
                        rel,
                        EvidenceProvenanceKind.OBSERVED_FACT,
                        ConfidenceLevel.HIGH,
                    )

            # README extraction (explicitly tagged as AUTHOR_CLAIM)
            if base.startswith("readme") and author_claimed_summary is None:
                author_claimed_summary = _extract_readme_summary(text)
                if author_claimed_summary:
                    if detected_description is None:
                        detected_description = author_claimed_summary
                    add_evidence(
                        "documentation",
                        (
                            "Extracted README project summary "
                            "(author claim; requires source verification)."
                        ),
                        rel,
                        EvidenceProvenanceKind.AUTHOR_CLAIM,
                        ConfidenceLevel.MEDIUM,
                    )

            # Dockerfile inspection
            if base.startswith("dockerfile"):
                docker_detected = True
                manifests.append(rel)
                add_evidence(
                    "runtime",
                    "Repository defines a Dockerfile.",
                    rel,
                    EvidenceProvenanceKind.OBSERVED_FACT,
                    ConfidenceLevel.HIGH,
                )
                for line in text.splitlines():
                    stripped = line.strip()
                    upper = stripped.upper()
                    if upper.startswith(("ENTRYPOINT ", "CMD ")):
                        entrypoints.append(f"{rel}: {stripped[:120]}")
                    if upper.startswith("USER ") and "root" in stripped.lower():
                        add_risk(
                            "dockerfile_root_user",
                            RiskSeverity.MEDIUM,
                            "Dockerfile Explicitly Sets Root User",
                            (
                                "Dockerfile sets USER root; Milestone 2 isolation "
                                "will enforce non-root execution."
                            ),
                            rel,
                        )
                    if "/var/run/docker.sock" in stripped:
                        add_risk(
                            "docker_socket_reference",
                            RiskSeverity.CRITICAL,
                            "Docker Socket Reference Detected",
                            (
                                "Dockerfile references /var/run/docker.sock, "
                                "which is prohibited in CyberSentinelAI."
                            ),
                            rel,
                        )
                    lower_line = stripped.lower()
                    if ("curl" in lower_line or "wget" in lower_line) and (
                        "| sh" in lower_line or "| bash" in lower_line
                    ):
                        add_risk(
                            "remote_pipe_shell_install",
                            RiskSeverity.HIGH,
                            "Remote Script Piped to Shell During Build",
                            "Dockerfile pipes remote content directly into a shell during build.",
                            rel,
                        )

            # Docker Compose inspection
            if "compose" in base and ext in {".yml", ".yaml"}:
                docker_compose_detected = True
                manifests.append(rel)
                add_evidence(
                    "runtime",
                    "Repository defines a Docker Compose configuration.",
                    rel,
                    EvidenceProvenanceKind.OBSERVED_FACT,
                    ConfidenceLevel.HIGH,
                )
                lower_text = text.lower()
                if "privileged: true" in lower_text:
                    add_risk(
                        "compose_privileged_container",
                        RiskSeverity.CRITICAL,
                        "Privileged Container Requested in Compose",
                        (
                            "Compose file requests privileged: true, "
                            "which is prohibited by CyberSentinelAI."
                        ),
                        rel,
                    )
                if "/var/run/docker.sock" in lower_text:
                    add_risk(
                        "docker_socket_mount",
                        RiskSeverity.CRITICAL,
                        "Docker Socket Mount Requested in Compose",
                        "Compose file mounts /var/run/docker.sock, which is prohibited.",
                        rel,
                    )
                if "network_mode: host" in lower_text or 'network_mode: "host"' in lower_text:
                    add_risk(
                        "compose_host_network",
                        RiskSeverity.HIGH,
                        "Host Networking Requested in Compose",
                        (
                            "Compose file requests host networking, "
                            "which violates assessment network isolation."
                        ),
                        rel,
                    )
                if "cap_add:" in lower_text:
                    add_risk(
                        "compose_cap_add",
                        RiskSeverity.HIGH,
                        "Additional Linux Capabilities Requested",
                        "Compose file requests extra Linux capabilities (cap_add).",
                        rel,
                    )
                for svc_name, svc_pat in _EXTERNAL_SERVICE_IMAGES.items():
                    if svc_pat.search(text):
                        external_services.add(svc_name)

            # Manifest parsing (Python / Node / Go / Rust)
            if base == "pyproject.toml":
                languages.add("python")
                manifests.append(rel)
                try:
                    parsed_toml = tomllib.loads(text)
                    proj = parsed_toml.get("project", {})
                    if isinstance(proj, dict):
                        if isinstance(proj.get("name"), str) and proj["name"].strip():
                            detected_name = proj["name"].strip()[:160]
                        if isinstance(proj.get("version"), str) and proj["version"].strip():
                            detected_version = proj["version"].strip()[:64]
                        if isinstance(proj.get("description"), str) and proj["description"].strip():
                            detected_description = proj["description"].strip()[:400]
                        scripts = proj.get("scripts", {})
                        if isinstance(scripts, dict):
                            for k, v in list(scripts.items())[:10]:
                                entrypoints.append(f"{rel}: {k}={v}")
                    add_evidence(
                        "runtime",
                        "Parsed Python pyproject.toml manifest.",
                        rel,
                        EvidenceProvenanceKind.OBSERVED_FACT,
                        ConfidenceLevel.HIGH,
                    )
                except Exception:
                    add_evidence(
                        "runtime",
                        "Found malformed pyproject.toml; could not parse TOML.",
                        rel,
                        EvidenceProvenanceKind.OBSERVED_FACT,
                        ConfidenceLevel.LOW,
                    )
            elif base.startswith("requirements") and ext == ".txt":
                languages.add("python")
                manifests.append(rel)
                add_evidence(
                    "runtime",
                    "Detected Python requirements manifest.",
                    rel,
                    EvidenceProvenanceKind.OBSERVED_FACT,
                    ConfidenceLevel.HIGH,
                )
            elif base in {"setup.py", "setup.cfg", "pipfile"}:
                languages.add("python")
                manifests.append(rel)
                if base == "setup.py":
                    add_risk(
                        "python_setup_py",
                        RiskSeverity.LOW,
                        "Legacy setup.py Present",
                        (
                            "Repository includes setup.py; must only be installed "
                            "inside an isolated build container."
                        ),
                        rel,
                    )
            elif base == "package.json":
                languages.add("nodejs")
                manifests.append(rel)
                try:
                    pkg = json.loads(text)
                    if isinstance(pkg, dict):
                        if isinstance(pkg.get("name"), str) and pkg["name"].strip():
                            detected_name = pkg["name"].strip()[:160]
                        if isinstance(pkg.get("version"), str) and pkg["version"].strip():
                            detected_version = pkg["version"].strip()[:64]
                        if isinstance(pkg.get("description"), str) and pkg["description"].strip():
                            detected_description = pkg["description"].strip()[:400]
                        if isinstance(pkg.get("license"), str) and license_spdx is None:
                            license_spdx = pkg["license"].strip()[:64]
                        scripts = pkg.get("scripts", {})
                        if isinstance(scripts, dict):
                            for hook in ("preinstall", "postinstall", "prepare"):
                                if hook in scripts:
                                    add_risk(
                                        f"npm_{hook}_hook",
                                        RiskSeverity.MEDIUM,
                                        f"npm Lifecycle Hook '{hook}' Present",
                                        (
                                            "Package manifest defines an npm install "
                                            "lifecycle hook; never run on host."
                                        ),
                                        rel,
                                    )
                            for k in ("start", "cli", "scan"):
                                if k in scripts:
                                    entrypoints.append(f"{rel}: npm run {k}")
                    add_evidence(
                        "runtime",
                        "Parsed Node.js package.json manifest.",
                        rel,
                        EvidenceProvenanceKind.OBSERVED_FACT,
                        ConfidenceLevel.HIGH,
                    )
                except json.JSONDecodeError:
                    add_evidence(
                        "runtime",
                        "Found malformed package.json; could not parse JSON.",
                        rel,
                        EvidenceProvenanceKind.OBSERVED_FACT,
                        ConfidenceLevel.LOW,
                    )
            elif base == "go.mod":
                languages.add("go")
                manifests.append(rel)
                add_evidence(
                    "runtime",
                    "Detected Go module manifest (go.mod).",
                    rel,
                    EvidenceProvenanceKind.OBSERVED_FACT,
                    ConfidenceLevel.HIGH,
                )
            elif base == "cargo.toml":
                languages.add("rust")
                manifests.append(rel)
                try:
                    cargo = tomllib.loads(text)
                    pkg = cargo.get("package", {})
                    if isinstance(pkg, dict):
                        if isinstance(pkg.get("name"), str) and pkg["name"].strip():
                            detected_name = pkg["name"].strip()[:160]
                        if isinstance(pkg.get("version"), str) and pkg["version"].strip():
                            detected_version = pkg["version"].strip()[:64]
                        if isinstance(pkg.get("license"), str) and license_spdx is None:
                            license_spdx = pkg["license"].strip()[:64]
                except Exception:
                    add_evidence(
                        "runtime",
                        "Found malformed Cargo.toml; could not parse TOML.",
                        rel,
                        EvidenceProvenanceKind.OBSERVED_FACT,
                        ConfidenceLevel.LOW,
                    )
                add_evidence(
                    "runtime",
                    "Detected Rust Cargo.toml manifest.",
                    rel,
                    EvidenceProvenanceKind.OBSERVED_FACT,
                    ConfidenceLevel.HIGH,
                )

            # Shell script static risk inspection (text-only, never executed)
            if ext == ".sh":
                languages.add("shell")
                lower_sh = text.lower()
                if "sudo " in lower_sh:
                    add_risk(
                        "shell_sudo_usage",
                        RiskSeverity.MEDIUM,
                        "Shell Script References sudo",
                        "Shell script contains sudo commands; must not execute on host.",
                        rel,
                    )
                if ("curl " in lower_sh or "wget " in lower_sh) and (
                    "| sh" in lower_sh or "| bash" in lower_sh
                ):
                    add_risk(
                        "shell_remote_pipe_exec",
                        RiskSeverity.HIGH,
                        "Shell Script Pipes Remote Download to Shell",
                        "Shell script downloads and pipes remote code into a shell.",
                        rel,
                    )

            # Environment variable extraction
            if is_env_example:
                config_files.append(rel)
                for line in text.splitlines():
                    m = _ENV_VAR_ASSIGN_RE.match(line)
                    if m and len(env_vars) < MAX_ENV_VARS:
                        var_name = m.group(1)
                        env_vars.add(var_name)
                        if any(tok in var_name for tok in ("KEY", "TOKEN", "SECRET", "PASS")):
                            credential_inputs.add(var_name)
                add_evidence(
                    "configuration",
                    "Extracted environment variable declarations from example env file.",
                    rel,
                    EvidenceProvenanceKind.OBSERVED_FACT,
                    ConfidenceLevel.HIGH,
                )
            elif ext in {".yaml", ".yml", ".toml", ".json"} and "config" in lower:
                config_files.append(rel)

            # Language inference from source extensions
            if ext == ".py":
                languages.add("python")
            elif ext in {".ts", ".tsx", ".js", ".jsx"}:
                languages.add("nodejs")
            elif ext == ".go":
                languages.add("go")
            elif ext == ".rs":
                languages.add("rust")

            # Source-level environment variable references
            for m in _ENV_VAR_REF_RE.finditer(text):
                if len(env_vars) < MAX_ENV_VARS:
                    var_name = m.group(1)
                    env_vars.add(var_name)
                    if any(tok in var_name for tok in ("KEY", "TOKEN", "SECRET", "PASS")):
                        credential_inputs.add(var_name)

            # LLM provider & model detection
            for provider_name, pat in _LLM_PROVIDER_PATTERNS.items():
                if pat.search(text):
                    llm_providers.add(provider_name)
                    if not is_doc:
                        direct_provider_api = True
            for m in _MODEL_ID_RE.finditer(text):
                if len(model_refs) < 15:
                    model_refs.add(m.group(1))
            if re.search(
                r"\b(?:langgraph|crewai|autogen|agent\s+loop|autonomous\s+agent|tool_use|function_calling)\b",
                text,
                re.I,
            ):
                agentic_signals += 1

            # Capability signals
            for cap_name, pat in _CAPABILITY_KEYWORDS.items():
                if pat.search(text) and len(capability_hits[cap_name]) < 5:
                    capability_hits[cap_name].append(rel)

            # Target input & output format signals
            if re.search(
                r"(?:--target|--url|-u\s+http|TARGET_URL|argparse|click\.option|typer)", text, re.I
            ):
                target_input_mechanisms.add("cli_arguments_or_env")
            if re.search(r"\b(?:fastapi|flask|express|uvicorn|streamlit|gradio)\b", text, re.I):
                target_input_mechanisms.add("web_or_api_service")
            for fmt, pat in _OUTPUT_FORMAT_PATTERNS.items():
                if pat.search(text):
                    output_formats.add(fmt)
            if re.search(r"\b(?:reports/|output/|results/|artifacts/)\b", text, re.I):
                output_locations.add("workspace_output_directory")

            # Docker socket / privileged checks in source
            if not is_docker and "/var/run/docker.sock" in text:
                add_risk(
                    "source_docker_sock_ref",
                    RiskSeverity.CRITICAL,
                    "Source Code References Docker Socket",
                    "Source file references /var/run/docker.sock.",
                    rel,
                )

        # Derive capability classifications
        detected_capabilities = sorted(k for k, hits in capability_hits.items() if hits)
        for cap_name in detected_capabilities:
            add_evidence(
                "capability",
                (
                    f"Detected '{cap_name}' capability signals across "
                    f"{len(capability_hits[cap_name])} file(s)."
                ),
                capability_hits[cap_name][0],
                EvidenceProvenanceKind.INFERENCE,
                ConfidenceLevel.MEDIUM,
            )

        # Derive LLM requirement level
        if llm_providers and direct_provider_api:
            llm_level = LLMRequirementLevel.REQUIRED
            providers_csv = ", ".join(sorted(llm_providers))
            add_evidence(
                "llm",
                f"Detected LLM provider references in source/manifests: {providers_csv}.",
                manifests[0] if manifests else (all_files[0][0] if all_files else "."),
                EvidenceProvenanceKind.INFERENCE,
                ConfidenceLevel.HIGH,
            )
        elif llm_providers:
            llm_level = LLMRequirementLevel.OPTIONAL
        else:
            llm_level = LLMRequirementLevel.NOT_IDENTIFIED

        # Derive operating model
        if llm_level is LLMRequirementLevel.REQUIRED and agentic_signals > 0:
            operating_model = OperatingModel.AUTONOMOUS_AI
        elif llm_level in {LLMRequirementLevel.REQUIRED, LLMRequirementLevel.OPTIONAL}:
            operating_model = OperatingModel.AI_ASSISTED
        elif detected_capabilities:
            operating_model = OperatingModel.TRADITIONAL_AUTOMATED
        else:
            operating_model = OperatingModel.UNKNOWN

        # Derive supported target types & testing approach
        supported_targets: list[str] = []
        if "web_application" in detected_capabilities:
            supported_targets.append("url")
        if "api" in detected_capabilities:
            supported_targets.append("api")
        if "network" in detected_capabilities:
            supported_targets.extend(["hostname", "ip", "cidr"])
        if "source_code" in detected_capabilities:
            supported_targets.extend(["local_directory", "git_repository"])
        supported_targets = sorted(set(supported_targets))

        if "source_code" in detected_capabilities and any(
            c in detected_capabilities for c in ("web_application", "api", "network")
        ):
            testing_approach = TestingApproach.MIXED
        elif "source_code" in detected_capabilities:
            testing_approach = TestingApproach.WHITE_BOX
        elif any(c in detected_capabilities for c in ("web_application", "api", "network")):
            testing_approach = (
                TestingApproach.GREY_BOX if credential_inputs else TestingApproach.BLACK_BOX
            )
        else:
            testing_approach = TestingApproach.UNKNOWN

        # Explicit unknowns (never invent capabilities)
        if not docker_detected and not docker_compose_detected:
            unknowns.append(
                "No Dockerfile or Docker Compose file detected; isolated containerization "
                "template will need manual verification in Milestone 2."
            )
        if not detected_capabilities:
            unknowns.append(
                "Primary penetration-testing capabilities could not be established statically; "
                "manual inspection required."
            )
        if not supported_targets:
            unknowns.append(
                "Supported target types could not be conclusively established "
                "from static source inspection."
            )
        if not entrypoints:
            unknowns.append(
                "Execution entrypoint / CLI invocation command was not conclusively identified."
            )
        if not output_formats:
            unknowns.append(
                "Structured output format (e.g., JSON/SARIF/HTML) was not conclusively identified."
            )

        broker_notes = (
            "Tool references direct LLM provider SDKs/keys; in Milestone 3 it must be wired "
            "through the backend-owned Tool LLM Broker (ADR-009) rather than host API keys."
            if direct_provider_api
            else "No direct LLM provider API usage detected statically."
        )

        # Determine Milestone 1 post-analysis readiness status (NEVER 'ready')
        has_high_or_critical_risk = any(
            r["severity"] in {RiskSeverity.CRITICAL.value, RiskSeverity.HIGH.value} for r in risks
        )
        needs_config = bool(
            llm_level is LLMRequirementLevel.REQUIRED
            or env_vars
            or external_services
            or not docker_detected
        )
        if has_high_or_critical_risk:
            recommended_status = ToolReadinessStatus.NEEDS_ATTENTION
        elif needs_config:
            recommended_status = ToolReadinessStatus.CONFIGURATION_REQUIRED
        else:
            recommended_status = ToolReadinessStatus.ANALYSIS_COMPLETED

        analysis_payload: dict[str, Any] = {
            "schema_version": "1.0.0",
            "static_analysis_disclaimer": (
                "Static analysis inspects repository files without executing code. "
                "It does not prove a repository is safe or ready for assessment execution."
            ),
            "identity": {
                "detected_name": detected_name,
                "detected_description": detected_description,
                "detected_version": detected_version,
                "license_spdx": license_spdx,
            },
            "purpose_and_capabilities": {
                "categories": detected_capabilities,
                "operating_model": operating_model.value,
                "author_claimed_summary": author_claimed_summary,
            },
            "testing_approach": {
                "approach": testing_approach.value,
                "required_knowledge": (
                    "Source code access"
                    if testing_approach is TestingApproach.WHITE_BOX
                    else "Target address / optional credentials"
                ),
                "credential_assumptions": sorted(credential_inputs),
                "authorization_note": (
                    "Testing knowledge assumptions are distinct from engagement authorization; "
                    "every assessment still requires explicit engagement authorization and policy."
                ),
            },
            "runtime_and_dependencies": {
                "docker_detected": docker_detected,
                "docker_compose_detected": docker_compose_detected,
                "languages": sorted(languages),
                "manifests": sorted(set(manifests))[:50],
                "environment_variables": sorted(env_vars),
                "config_files": sorted(set(config_files))[:50],
                "external_services": sorted(external_services),
                "entrypoints": entrypoints[:20],
            },
            "llm_requirements": {
                "requirement_level": llm_level.value,
                "providers_detected": sorted(llm_providers),
                "model_references": sorted(model_refs),
                "direct_provider_api_detected": direct_provider_api,
                "broker_integration_notes": broker_notes,
            },
            "inputs_and_outputs": {
                "target_input_mechanisms": sorted(target_input_mechanisms),
                "supported_target_types": supported_targets,
                "credential_inputs": sorted(credential_inputs),
                "output_formats": sorted(output_formats),
                "output_locations": sorted(output_locations),
            },
            "security_risks": risks,
            "evidence": evidence,
            "unknowns": unknowns,
            "stats": {
                "files_inspected": files_inspected,
                "files_skipped_oversized": files_skipped_oversized,
                "files_skipped_binary": files_skipped_binary,
                "total_bytes_read": MAX_TOTAL_READ_BYTES - budget,
                "prompt_injection_signals": prompt_injection_signals,
            },
        }

        return StaticAnalysisResult(
            detected_name=detected_name,
            detected_description=detected_description,
            detected_version=detected_version,
            license_spdx=license_spdx,
            recommended_status=recommended_status,
            analysis=analysis_payload,
        )
