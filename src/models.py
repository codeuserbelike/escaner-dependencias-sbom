"""Modelos de datos para componentes SBOM, avisos CVE y resultados de auditoría SCA."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITY_ORDER: tuple[str, ...] = ("CRITICAL", "HIGH", "MEDIUM", "LOW")

ECOSYSTEM_LABELS: dict[str, str] = {
    "pypi": "PyPI (Python)",
    "npm": "npm (Node.js)",
    "maven": "Maven (Java)",
}


@dataclass(frozen=True)
class Component:
    """Dependencia de software extraída de un manifiesto de ecosistema."""

    name: str
    version: str
    ecosystem: str  # "pypi", "npm", "maven"
    purl: str
    source_file: str
    group: str = ""
    scope: str = "required"  # "required" | "optional" (CycloneDX 1.5)
    raw_spec: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serializa el componente a un diccionario JSON."""
        return asdict(self)


@dataclass(frozen=True)
class Advisory:
    """Entrada del catálogo offline de vulnerabilidades CVE históricas."""

    cve_id: str
    ecosystem: str
    package: str  # Nombre normalizado (o artifactId en Maven)
    min_affected: str
    fixed_version: str
    cvss_score: float
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    cwe_id: str
    title: str
    description: str
    remediation: str
    group: str = ""  # groupId opcional para precisión en Maven


@dataclass(frozen=True)
class VulnerabilityFinding:
    """Hallazgo de CVE emparejado con un componente real del manifiesto."""

    cve_id: str
    component_name: str
    component_version: str
    ecosystem: str
    purl: str
    source_file: str
    scope: str
    cvss_score: float
    severity: str
    cwe_id: str
    title: str
    description: str
    fixed_version: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        """Serializa el hallazgo a un diccionario JSON."""
        return asdict(self)


@dataclass
class AuditSummary:
    """Resumen consolidado de la auditoría de cadena de suministro (SBOM + SCA)."""

    scan_dir: str
    scanned_files: list[str]
    total_components: int
    vulnerable_components: int
    total_findings: int
    severity_counts: dict[str, int]
    ecosystem_counts: dict[str, int]
    ecosystem_vulnerable_counts: dict[str, int]
    ecosystem_findings: dict[str, int]
    security_score: int
    grade: str
    max_cvss: float
    findings: list[VulnerabilityFinding] = field(default_factory=list)
    components: list[Component] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serializa el resumen ejecutivo y hallazgos para exportación JSON."""
        return {
            "scan_dir": self.scan_dir,
            "scanned_files": self.scanned_files,
            "total_components": self.total_components,
            "vulnerable_components": self.vulnerable_components,
            "clean_components": self.total_components - self.vulnerable_components,
            "total_findings": self.total_findings,
            "severity_counts": self.severity_counts,
            "ecosystem_counts": self.ecosystem_counts,
            "ecosystem_vulnerable_counts": self.ecosystem_vulnerable_counts,
            "ecosystem_findings": self.ecosystem_findings,
            "security_score": self.security_score,
            "grade": self.grade,
            "max_cvss": self.max_cvss,
            "findings": [f.to_dict() for f in self.findings],
        }
