"""M3: Dedicated YARA Detection Engine & Rule Manager.

Loads, validates, and manages categorized YARA rule sets from `data/yara_rules/`.
Isolates invalid rules gracefully so a syntax error in one file never aborts valid
rule groups, supports enabling/disabling rule groups, redacts sensitive matched
evidence, and emits canonical Finding objects.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from engine.models import (
    ExtractionResult,
    Finding,
    FindingClassification,
    ModuleName,
    Severity,
)
from engine.utils import iter_rootfs_files, mask_credentials, redact_secret

logger = logging.getLogger(__name__)

DEFAULT_YARA_RULES_DIR = Path(__file__).resolve().parent.parent / "data" / "yara_rules"
YARA_RULESET_VERSION = "1.0.0"

_REDACTED_CATEGORIES = {"embedded_credentials", "private_keys_and_certificates"}
_SEVERITY_TO_CVSS = {
    "critical": 9.0,
    "high": 7.5,
    "medium": 5.5,
    "low": 3.0,
    "info": None,
}


@dataclass
class RuleGroupStatus:
    group: str
    path: str
    valid: bool
    enabled: bool = True
    error: Optional[str] = None
    rule_count: int = 0
    compiled: Any = field(default=None, repr=False)


class YaraRuleManager:
    """Manages loading, validation, enabling/disabling, and status of YARA rule groups."""

    def __init__(
        self,
        rules_dir: Optional[str | Path] = None,
        disabled_groups: Optional[set[str]] = None,
    ) -> None:
        self.rules_dir = Path(rules_dir) if rules_dir else DEFAULT_YARA_RULES_DIR
        self.disabled_groups: set[str] = {g.lower() for g in (disabled_groups or set())}
        self.groups: dict[str, RuleGroupStatus] = {}
        self.yara_available: bool = False
        self._load_all()

    def _load_all(self) -> None:
        try:
            import yara  # type: ignore

            self.yara_available = True
        except Exception:
            self.yara_available = False
            logger.warning("yara-python is not installed; YARA scanning will be skipped.")
            return

        if not self.rules_dir.is_dir():
            return

        for rule_file in sorted(self.rules_dir.glob("*.yar")) + sorted(self.rules_dir.glob("*.yara")):
            group_name = rule_file.stem
            enabled = group_name.lower() not in self.disabled_groups
            try:
                source = rule_file.read_text(encoding="utf-8")
                compiled = yara.compile(source=source)
                rule_count = sum(1 for line in source.splitlines() if line.lstrip().startswith("rule "))
                self.groups[group_name] = RuleGroupStatus(
                    group=group_name,
                    path=str(rule_file),
                    valid=True,
                    enabled=enabled,
                    rule_count=rule_count,
                    compiled=compiled,
                )
            except Exception as exc:
                logger.warning("Invalid YARA rule file '%s': %s", rule_file.name, exc)
                self.groups[group_name] = RuleGroupStatus(
                    group=group_name,
                    path=str(rule_file),
                    valid=False,
                    enabled=False,
                    error=str(exc),
                )

    def set_group_enabled(self, group_name: str, enabled: bool) -> bool:
        status = self.groups.get(group_name)
        if not status or not status.valid:
            return False
        status.enabled = enabled
        if enabled:
            self.disabled_groups.discard(group_name.lower())
        else:
            self.disabled_groups.add(group_name.lower())
        return True

    def validate_rule_source(self, source: str) -> tuple[bool, Optional[str]]:
        """Validate a YARA rule string without mutating loaded groups."""
        try:
            import yara  # type: ignore

            yara.compile(source=source)
            return True, None
        except Exception as exc:
            return False, str(exc)

    def get_status(self) -> dict[str, Any]:
        """Return rule version, loaded group statuses, and invalid rule diagnostics."""
        valid_groups = [g for g in self.groups.values() if g.valid]
        invalid_groups = [g for g in self.groups.values() if not g.valid]
        return {
            "available": self.yara_available,
            "ruleset_version": YARA_RULESET_VERSION,
            "rules_dir": str(self.rules_dir),
            "total_groups": len(self.groups),
            "valid_groups": len(valid_groups),
            "enabled_groups": sum(1 for g in valid_groups if g.enabled),
            "invalid_groups": [
                {"group": g.group, "error": g.error} for g in invalid_groups
            ],
            "total_rules": sum(g.rule_count for g in valid_groups),
            "groups": [
                {
                    "group": g.group,
                    "valid": g.valid,
                    "enabled": g.enabled,
                    "rule_count": g.rule_count,
                    "error": g.error,
                }
                for g in self.groups.values()
            ],
        }


def _extract_match_snippet(match: Any, redact: bool) -> str:
    """Safely format matched YARA evidence, redacting sensitive content."""
    snippets: list[str] = []
    strings = getattr(match, "strings", []) or []
    for s in strings[:3]:
        # yara-python >= 4.3 uses StringMatch objects with .instances
        instances = getattr(s, "instances", None)
        ident = getattr(s, "identifier", "$match")
        if instances is not None:
            for inst in instances[:1]:
                raw = getattr(inst, "matched_data", b"")
                text = raw.decode("utf-8", errors="replace").strip()
                if redact:
                    text = redact_secret(text)
                text = mask_credentials(text)
                snippets.append(f"{ident}={text[:80]}")
        elif isinstance(s, tuple) and len(s) >= 3:
            # Older yara-python tuple format: (offset, identifier, data)
            ident = str(s[1])
            raw = s[2]
            text = raw.decode("utf-8", errors="replace").strip() if isinstance(raw, bytes) else str(raw)
            if redact:
                text = redact_secret(text)
            text = mask_credentials(text)
            snippets.append(f"{ident}={text[:80]}")
    return "; ".join(snippets) if snippets else f"Matched YARA rule {match.rule}"


def scan(
    extraction: ExtractionResult,
    rules_dir: Optional[str | Path] = None,
    enabled_groups: Optional[list[str]] = None,
    disabled_groups: Optional[set[str]] = None,
    max_file_size_bytes: int = 8 * 1024 * 1024,
    max_files: int = 5000,
) -> list[Finding]:
    """Run YARA rule sets across extracted firmware rootfs files.

    Returns canonical `list[Finding]` with `module=ModuleName.YARA_SCANNER`.
    """
    if not extraction.rootfs_path:
        return []
    rootfs = Path(extraction.rootfs_path)
    if not rootfs.is_dir():
        return []

    manager = YaraRuleManager(rules_dir=rules_dir, disabled_groups=disabled_groups)
    if not manager.yara_available:
        raise RuntimeError("YARA rules cannot be loaded: yara-python is not installed")
    if not any(g.valid for g in manager.groups.values()):
        raise RuntimeError(f"No loadable YARA rule files in {manager.rules_dir}")

    active_groups: list[RuleGroupStatus] = []
    allowed_set = {g.lower() for g in enabled_groups} if enabled_groups else None
    for status in manager.groups.values():
        if not status.valid or not status.enabled or status.compiled is None:
            continue
        if allowed_set is not None and status.group.lower() not in allowed_set:
            continue
        active_groups.append(status)

    if not active_groups:
        return []

    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    for rel_path, abs_path in iter_rootfs_files(
        rootfs, max_files=max_files, max_size_bytes=max_file_size_bytes
    ):
        try:
            data = abs_path.read_bytes()
        except OSError:
            continue
        if not data:
            continue

        for grp in active_groups:
            try:
                matches = grp.compiled.match(data=data, timeout=5)
            except Exception as exc:
                logger.debug("YARA scan error on %s with group %s: %s", rel_path, grp.group, exc)
                continue

            for match in matches:
                meta = getattr(match, "meta", {}) or {}
                rule_id = str(meta.get("id") or match.rule)
                key = (rule_id, rel_path)
                if key in seen:
                    continue
                seen.add(key)

                category = str(meta.get("category") or grp.group)
                sev_str = str(meta.get("severity") or "medium").lower()
                severity = Severity(sev_str) if sev_str in {s.value for s in Severity} else Severity.MEDIUM
                try:
                    confidence = float(meta.get("confidence", 0.8))
                except (TypeError, ValueError):
                    confidence = 0.8
                confidence = max(0.0, min(1.0, confidence))

                description = str(meta.get("description") or f"YARA rule {match.rule} matched.")
                recommendation = str(
                    meta.get("recommendation")
                    or f"Inspect {rel_path} for indicators matching YARA rule {match.rule}."
                )
                redact = category in _REDACTED_CATEGORIES
                evidence = _extract_match_snippet(match, redact=redact)

                findings.append(
                    Finding(
                        module=ModuleName.YARA_SCANNER,
                        type=f"yara_{category}",
                        severity=severity,
                        title=f"YARA [{rule_id}]: {match.rule.replace('_', ' ')}",
                        file=rel_path,
                        evidence=f"{evidence} — {description}",
                        cve=None,
                        cvss=_SEVERITY_TO_CVSS.get(severity.value),
                        recommendation=recommendation,
                        confidence=confidence,
                        category=category,
                        classification=FindingClassification.SUSPICIOUS_INDICATOR.value,
                        needs_verification=True,  # a rule match is an indicator, never proof
                        metadata={
                            "rule_id": rule_id,
                            "rule_name": match.rule,
                            "rule_group": grp.group,
                            "rule_version": str(meta.get("version", YARA_RULESET_VERSION)),
                            "explanation": description,
                        },
                    )
                )

    return findings
