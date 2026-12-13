"""VulnClaw CodeScan engine — local source-code static analysis.

Pure-Python, zero extra dependencies. Layered like DeepSec shield:

- L1: instant regex + entropy detection (default on)
- L2: structural taint-ish checks (default on)
- L3: LLM-assisted semantic review (opt-in; requires configured provider)

The scanner walks a directory (or single file), skips noise (node_modules,
.git, binaries, lockfiles), and emits `CodeFinding` records compatible with
the existing `VulnerabilityFinding` schema so reports/streams integrate with
the rest of VulnClaw unchanged.
"""

from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

from vulnclaw.codescan.rules import (
    L1_RULES,
    L2_RULES,
    CodeFinding,
    L1Rule,
    detect_language,
    should_scan_file,
)


@dataclass
class ScanResult:
    """Aggregated outcome of a code scan."""

    path: str
    files_scanned: int = 0
    files_skipped: int = 0
    findings: list[CodeFinding] = field(default_factory=list)
    duration_ms: float = 0.0
    layers: list[str] = field(default_factory=lambda: ["L1", "L2"])
    errors: list[str] = field(default_factory=list)

    @property
    def severity_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def summary(self) -> str:
        counts = self.severity_counts
        parts = [
            f"{counts.get(k, 0)} {k.lower()}" for k in ("Critical", "High", "Medium", "Low", "Info") if counts.get(k)
        ]
        detail = ", ".join(parts) if parts else "no findings"
        return (
            f"Scanned {self.files_scanned} file(s) in {self.duration_ms:.1f} ms; "
            f"{len(self.findings)} finding(s) ({detail})."
        )


def _iter_source_files(path: str) -> tuple[list[str], int]:
    """Yield source files to scan. Returns (files, skipped_count)."""
    files: list[str] = []
    skipped = 0
    if os.path.isfile(path):
        if should_scan_file(path):
            files.append(path)
        else:
            skipped = 1
        return files, skipped

    for root, dirs, names in os.walk(path):
        # Prune noise directories in place (os.walk mutates `dirs`).
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS_SET and not d.startswith(".")]
        for name in names:
            full = os.path.join(root, name)
            if should_scan_file(full):
                files.append(full)
            else:
                skipped += 1
    files.sort()
    return files, skipped


# Local copy to avoid importing the private set name from rules each call.
from vulnclaw.codescan.rules import SKIP_DIRS as _SKIP_DIRS_SET  # noqa: E402


def _scan_lines(
    file_path: str,
    language: Optional[str],
    lines: list[str],
    rules: Iterable[L1Rule],
    layer: str,
) -> list[CodeFinding]:
    findings: list[CodeFinding] = []
    for idx, line in enumerate(lines, start=1):
        # Keep only the highest-priority rule per line to avoid duplicate
        # noise (e.g. a key literal matches both the OpenAI-key rule and the
        # generic credential rule).
        best: Optional[tuple[int, L1Rule, "re.Match[str]"]] = None
        for rule in rules:
            if rule.language_hint is not None and rule.language_hint != language:
                continue
            if rule.language_hints is not None and language not in rule.language_hints:
                continue
            # Rules tagged for a different layer are skipped by other layers.
            if rule.detection_layer != layer:
                continue
            m = rule.match(line)
            if m is None:
                continue
            priority = _RULE_PRIORITY.get(rule.rule_id, 50)
            if best is None or priority < best[0]:
                best = (priority, rule, m)
        if best is None:
            continue
        _prio, rule, m = best
        evidence = line.strip()[:160]
        findings.append(
            CodeFinding(
                rule_id=rule.rule_id,
                title=rule.title,
                severity=rule.severity,
                file=file_path,
                line=idx,
                column=m.start() + 1,
                evidence=evidence,
                description=rule.description,
                remediation=rule.remediation,
                cwe=rule.cwe,
                detection_layer=layer,
                confidence=rule.entropy_min if rule.entropy_min > 0 else 0.9,
            )
        )
    return findings


# Explicit per-line rule priority (lower = wins when several rules hit one line).
_RULE_PRIORITY: dict[str, int] = {
    "hardcoded_openai_key": 10,
    "hardcoded_aws_key": 10,
    "hardcoded_private_key": 10,
    "hardcoded_password": 20,
    "ai_placeholder_secret": 30,
    "dangerous_eval": 10,
    "xss_inner_html": 10,
    "command_injection": 10,
    "sql_string_concat": 10,
    "path_traversal": 10,
    "ssrf_url_fetch": 10,
    "insecure_deserialization": 10,
    "weak_crypto": 20,
    "insecure_http": 40,
    "unsafe_debug_true": 30,
    "missing_auth_check": 60,
    "ai_hallucinated_dependency": 70,
}


def scan_code(
    path: str,
    *,
    layers: Iterable[str] = ("L1", "L2"),
    progress: Optional[Any] = None,
    exclude_rules: Optional[Iterable[str]] = None,
    min_severity: Optional[str] = None,
) -> ScanResult:
    """Scan a file or directory for code vulnerabilities.

    Args:
        path: file or directory to scan.
        layers: which detection layers to run ("L1", "L2", "L3").
        progress: optional callable(file_path, findings_so_far) for streaming UI.
        exclude_rules: rule ids to drop from the result.
        min_severity: lowest severity to keep (Critical/High/Medium/Low/Info).
    """
    start = time.perf_counter()
    layer_set = {lyr.upper() for lyr in layers}
    result = ScanResult(path=path, layers=sorted(layer_set))
    excluded = {r.strip() for r in (exclude_rules or []) if r and r.strip()}

    files, skipped = _iter_source_files(path)
    result.files_skipped = skipped

    # Choose rule sets by layer. L3 is LLM-assisted; handled in `scan_code_llm`.
    rules: list[L1Rule] = []
    if "L1" in layer_set:
        rules.extend(L1_RULES)
    if "L2" in layer_set:
        rules.extend(L2_RULES)

    for file_path in files:
        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as fh:
                lines = fh.readlines()
        except OSError:
            result.files_skipped += 1
            continue
        result.files_scanned += 1
        language = detect_language(file_path)
        # Run each layer's rule set independently so the layer tag is accurate.
        l1_hits = _scan_lines(file_path, language, lines, L1_RULES, layer="L1") if "L1" in layer_set else []
        l2_hits = _scan_lines(file_path, language, lines, L2_RULES, layer="L2") if "L2" in layer_set else []
        result.findings.extend(l1_hits)
        result.findings.extend(l2_hits)
        if progress is not None:
            progress(file_path, len(result.findings))

    result.findings = _filter_findings(result.findings, excluded, min_severity)
    result.duration_ms = (time.perf_counter() - start) * 1000.0
    return result


_SEVERITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


def _filter_findings(
    findings: list[CodeFinding],
    excluded: set[str],
    min_severity: Optional[str],
) -> list[CodeFinding]:
    """Drop excluded rules and findings below the severity floor."""
    floor = None
    if min_severity:
        norm = min_severity.strip().capitalize()
        floor = _SEVERITY_RANK.get(norm)
        if floor is None:
            raise ValueError(f"unknown severity: {min_severity}")
    out: list[CodeFinding] = []
    for f in findings:
        if excluded and f.rule_id in excluded:
            continue
        if floor is not None and _SEVERITY_RANK.get(f.severity, 99) > floor:
            continue
        out.append(f)
    return out


def scan_code_llm(
    path: str,
    *,
    findings: list[CodeFinding],
    llm_client: Any,
    progress: Optional[Any] = None,
    errors: Optional[list[str]] = None,
    max_files: int = 20,
    max_chars: int = 16_000,
    context_files: Optional[Iterable[str]] = None,
) -> list[CodeFinding]:
    """L3 LLM-assisted review.

    The LLM inspects the same files and reports semantic issues (missing auth,
    business-logic flaws, authorization gaps) that regex cannot see.
    Opt-in only: the caller must have configured an LLM provider.

    Args:
        errors: optional list collecting per-file failures. Previously failures
            were swallowed silently, which made L3 look like "no findings".
        max_files: cost cap on how many files are sent.
        max_chars: per-file character cap.
        context_files: extra files appended to every prompt so the model can
            compare a controller against its service/impl (cross-file context).

    Returns the combined finding list (original + LLM findings).
    """
    if llm_client is None:
        if errors is not None:
            errors.append("L3 skipped: no LLM client configured")
        return findings

    files, _skipped = _iter_source_files(path)
    combined = list(findings)
    ctx_blocks: list[str] = []
    for ctx_path in (context_files or []):
        try:
            with open(ctx_path, "r", encoding="utf-8", errors="replace") as fh:
                ctx_blocks.append(f"### Context: {ctx_path}\n```\n{fh.read(max_chars)}\n```")
        except OSError as exc:
            if errors is not None:
                errors.append(f"context {ctx_path}: {exc}")

    for file_path in files[:max_files]:
        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as fh:
                code = fh.read(max_chars)
        except OSError as exc:
            if errors is not None:
                errors.append(f"{file_path}: {exc}")
            continue
        if not code.strip():
            continue
        prompt = (
            "You are a code-security auditor. Review this source file and report "
            "security issues in JSON array format with fields: rule_id, title, "
            "severity (Critical/High/Medium/Low), line, evidence, remediation, cwe. "
            "Focus on missing authorization, insecure logic, and semantic flaws. "
            "When context files are provided, use them to judge whether the "
            "primary file enforces tenant/ownership checks. "
            "Return only the JSON array, no prose.\n\n"
            f"File: {file_path}\n\n```\n{code}\n```"
        )
        if ctx_blocks:
            prompt += "\n\n" + "\n\n".join(ctx_blocks)
        try:
            resp = llm_client.complete(prompt)
        except Exception as exc:  # noqa: BLE001 — report, don't hide
            if errors is not None:
                errors.append(f"{file_path}: LLM call failed: {type(exc).__name__}: {exc}")
            continue
        if not (resp or "").strip():
            if errors is not None:
                errors.append(f"{file_path}: LLM returned empty content")
            continue
        parsed = _parse_llm_findings(resp, file_path)
        if not parsed and resp.strip()[:1] not in ("[", "{"):
            if errors is not None:
                errors.append(f"{file_path}: LLM output was not JSON (first 80 chars: {resp.strip()[:80]!r})")
        combined.extend(parsed)
        if progress is not None:
            progress(file_path, len(combined))
    return combined


def _parse_llm_findings(raw: Any, file_path: str) -> list[CodeFinding]:
    """Best-effort parse of the LLM JSON response into CodeFinding records."""
    import json
    import re

    text = raw if isinstance(raw, str) else str(raw)
    text = text.strip()

    # strip ```json ... ``` fences
    fence = re.match(r"^```(?:json)?\s*(.*?)\s*```$", text, re.DOTALL | re.IGNORECASE)
    if fence:
        text = fence.group(1).strip()

    items: Any = None
    # 1) whole payload is JSON
    try:
        items = json.loads(text)
    except json.JSONDecodeError:
        # 2) extract the outermost JSON array (brace-balanced scan)
        start = text.find("[")
        if start == -1:
            # maybe an object wrapping {"findings": [...]}
            try:
                obj = json.loads(text[text.find("{"): text.rfind("}") + 1])
                if isinstance(obj, dict):
                    items = obj.get("findings") or obj.get("issues") or []
            except Exception:
                return []
        else:
            depth = 0
            end = -1
            for i in range(start, len(text)):
                ch = text[i]
                if ch == "[":
                    depth += 1
                elif ch == "]":
                    depth -= 1
                    if depth == 0:
                        end = i + 1
                        break
            if end == -1:
                return []
            try:
                items = json.loads(text[start:end])
            except json.JSONDecodeError:
                return []

    # An object may wrap the array, e.g. {"findings": [...]}
    if isinstance(items, dict):
        items = items.get("findings") or items.get("issues") or []

    out: list[CodeFinding] = []
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict):
            continue
        # normalise severity casing to what the report expects
        sev = str(item.get("severity", "Medium")).strip().capitalize()
        if sev not in ("Critical", "High", "Medium", "Low", "Info"):
            sev = "Medium"
        out.append(
            CodeFinding(
                rule_id=str(item.get("rule_id", "llm_semantic")),
                title=str(item.get("title", "LLM semantic finding")),
                severity=sev,
                file=file_path,
                line=_safe_int(item.get("line", 0)),
                evidence=str(item.get("evidence", "")),
                description=str(item.get("description", "")),
                remediation=str(item.get("remediation", "")),
                cwe=str(item.get("cwe", "")),
                detection_layer="L3",
                confidence=0.7,
            )
        )
    return out


def _safe_int(value: Any) -> int:
    try:
        return int(str(value).strip().split("-")[0].split(",")[0] or 0)
    except (TypeError, ValueError):
        return 0
