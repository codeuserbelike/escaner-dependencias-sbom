"""Comparador SemVer / PEP 440, motor de emparejamiento CVE y puntaje de seguridad."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterable

from src.advisory_db import ADVISORIES
from src.models import (
    SEVERITY_ORDER,
    Advisory,
    AuditSummary,
    Component,
    VulnerabilityFinding,
)
from src.parsers import normalize_pypi_name

# Penalizaciones transparentes sobre base 100 para el Supply Chain Security Score
SEVERITY_PENALTY: dict[str, int] = {
    "CRITICAL": 12,
    "HIGH": 6,
    "MEDIUM": 3,
    "LOW": 1,
}

_VERSION_CORE_RE = re.compile(r"^v?(\d+(?:\.\d+)*)(.*)$", re.IGNORECASE)
_PRERELEASE_RE = re.compile(
    r"^[._-]*(dev|alpha|a|beta|b|rc|pre|snapshot)[._-]*(\d*)", re.IGNORECASE
)
_PRERELEASE_RANK: dict[str, int] = {
    "dev": 0,
    "snapshot": 0,
    "alpha": 1,
    "a": 1,
    "beta": 2,
    "b": 2,
    "pre": 3,
    "rc": 4,
}


def parse_version(version_str: str) -> tuple[int, ...]:
    """Convierte una cadena SemVer / PEP 440 en una tupla de enteros comparable.

    Ejemplos:
        - `"2.14.1"` -> `(2, 14, 1)`
        - `"v4.17.21"` -> `(4, 17, 21)`
        - `"2.13.4.2"` -> `(2, 13, 4, 2)`
        - `"5.4"` -> `(5, 4)`
    """
    cleaned = version_str.strip()
    match = _VERSION_CORE_RE.match(cleaned)
    if not match:
        digits = re.findall(r"\d+", cleaned)
        return tuple(int(part) for part in digits) if digits else (0,)
    return tuple(int(part) for part in match.group(1).split("."))


def _parse_prerelease_tag(version_str: str) -> tuple[int, int]:
    """Devuelve (rango_estabilidad, numero_prerelease); versión final = (99, 0)."""
    match = _VERSION_CORE_RE.match(version_str.strip())
    if not match:
        return (99, 0)
    suffix = match.group(2).strip()
    if not suffix:
        return (99, 0)
    pre_match = _PRERELEASE_RE.match(suffix)
    if not pre_match:
        return (99, 0)
    label = pre_match.group(1).lower()
    pre_num = int(pre_match.group(2)) if pre_match.group(2) else 0
    return (_PRERELEASE_RANK.get(label, 5), pre_num)


def compare_versions(v1: str, v2: str) -> int:
    """Compara dos versiones SemVer / PEP 440 con relleno de ceros y pre-releases.

    Retorna:
        -1 si v1 < v2
         0 si v1 == v2
         1 si v1 > v2
    """
    t1 = parse_version(v1)
    t2 = parse_version(v2)
    max_len = max(len(t1), len(t2))
    padded1 = t1 + (0,) * (max_len - len(t1))
    padded2 = t2 + (0,) * (max_len - len(t2))

    if padded1 != padded2:
        return -1 if padded1 < padded2 else 1

    pre1 = _parse_prerelease_tag(v1)
    pre2 = _parse_prerelease_tag(v2)
    if pre1 != pre2:
        return -1 if pre1 < pre2 else 1
    return 0


def is_version_affected(
    version: str,
    fixed_version: str,
    min_affected: str = "0.0.0",
) -> bool:
    """Determina si `version` cae en el rango vulnerable `[min_affected, fixed_version)`.

    Devuelve `True` si `min_affected <= version < fixed_version`.
    """
    return (
        compare_versions(version, min_affected) >= 0
        and compare_versions(version, fixed_version) < 0
    )


def _component_matches_advisory(component: Component, advisory: Advisory) -> bool:
    """Verifica si un componente coincide en ecosistema, grupo y nombre con un aviso."""
    if component.ecosystem.lower() != advisory.ecosystem.lower():
        return False

    if component.ecosystem.lower() == "pypi":
        return normalize_pypi_name(component.name) == normalize_pypi_name(
            advisory.package
        )

    if component.ecosystem.lower() == "maven":
        if advisory.group and component.group.lower() != advisory.group.lower():
            return False
        return component.name.lower() == advisory.package.lower()

    return component.name.lower() == advisory.package.lower()


def compute_security_score(findings: Iterable[VulnerabilityFinding]) -> tuple[int, str]:
    """Calcula el Supply Chain Security Score (0–100) y calificación alfabética (A–F)."""
    penalty = sum(
        SEVERITY_PENALTY.get(f.severity.upper(), 1) for f in findings
    )
    score = max(0, min(100, 100 - penalty))

    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"

    return score, grade


def audit_components(
    components: list[Component],
    scanned_files: list[str],
    scan_dir: str,
    advisories: Iterable[Advisory] = ADVISORIES,
) -> AuditSummary:
    """Cruza los componentes parseados contra el catálogo offline de CVEs."""
    advisory_list = list(advisories)
    findings: list[VulnerabilityFinding] = []
    vulnerable_keys: set[tuple[str, str]] = set()
    eco_vulnerable_keys: dict[str, set[tuple[str, str]]] = {
        "pypi": set(),
        "npm": set(),
        "maven": set(),
    }

    for comp in components:
        for adv in advisory_list:
            if not _component_matches_advisory(comp, adv):
                continue
            if not is_version_affected(comp.version, adv.fixed_version, adv.min_affected):
                continue

            findings.append(
                VulnerabilityFinding(
                    cve_id=adv.cve_id,
                    component_name=(
                        f"{comp.group}:{comp.name}"
                        if comp.ecosystem == "maven" and comp.group
                        else comp.name
                    ),
                    component_version=comp.version,
                    ecosystem=comp.ecosystem,
                    purl=comp.purl,
                    source_file=comp.source_file,
                    scope=comp.scope,
                    cvss_score=adv.cvss_score,
                    severity=adv.severity,
                    cwe_id=adv.cwe_id,
                    title=adv.title,
                    description=adv.description,
                    fixed_version=adv.fixed_version,
                    remediation=adv.remediation,
                )
            )
            comp_key = (comp.purl, comp.source_file)
            vulnerable_keys.add(comp_key)
            eco_vulnerable_keys.setdefault(comp.ecosystem, set()).add(comp_key)

    # Ordenar hallazgos por CVSS descendente y luego por ID de CVE
    findings.sort(key=lambda f: (-f.cvss_score, f.cve_id, f.component_name))

    severity_counts = {sev: 0 for sev in SEVERITY_ORDER}
    ecosystem_findings: dict[str, int] = {"pypi": 0, "npm": 0, "maven": 0}
    for finding in findings:
        sev = finding.severity.upper()
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
        ecosystem_findings[finding.ecosystem] = (
            ecosystem_findings.get(finding.ecosystem, 0) + 1
        )

    ecosystem_counts: dict[str, int] = {"pypi": 0, "npm": 0, "maven": 0}
    for comp in components:
        ecosystem_counts[comp.ecosystem] = ecosystem_counts.get(comp.ecosystem, 0) + 1

    ecosystem_vulnerable_counts = {
        eco: len(keys) for eco, keys in eco_vulnerable_keys.items()
    }

    score, grade = compute_security_score(findings)
    max_cvss = max((f.cvss_score for f in findings), default=0.0)

    return AuditSummary(
        scan_dir=scan_dir,
        scanned_files=scanned_files,
        total_components=len(components),
        vulnerable_components=len(vulnerable_keys),
        total_findings=len(findings),
        severity_counts=severity_counts,
        ecosystem_counts=ecosystem_counts,
        ecosystem_vulnerable_counts=ecosystem_vulnerable_counts,
        ecosystem_findings=ecosystem_findings,
        security_score=score,
        grade=grade,
        max_cvss=max_cvss,
        findings=findings,
        components=components,
    )


def save_summary_json(summary: AuditSummary, output_path: Path) -> Path:
    """Guarda el resumen de auditoría SBOM + CVEs en formato JSON UTF-8."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(summary.to_dict(), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return output_path
