"""Generador de SBOM (Software Bill of Materials) en formato CycloneDX 1.5 JSON."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src import TOOL_NAME, __version__
from src.models import Component, VulnerabilityFinding


def _parse_cwe_number(cwe_id: str) -> int | None:
    """Extrae el identificador numérico de una cadena como `CWE-917`."""
    digits = "".join(ch for ch in cwe_id if ch.isdigit())
    return int(digits) if digits else None


def generate_cyclonedx_sbom(
    components: list[Component],
    project_name: str = "polyglot-banking-microservice",
    project_version: str = "1.0.0",
    findings: list[VulnerabilityFinding] | None = None,
) -> dict[str, Any]:
    """Construye un documento CycloneDX 1.5 JSON válido con inventario y CVEs.

    Cumple la especificación CycloneDX 1.5:
      - `bomFormat`: `"CycloneDX"`
      - `specVersion`: `"1.5"`
      - `serialNumber`: `"urn:uuid:<uuid4>"`
      - `metadata`: marca temporal UTC, metadatos de la herramienta y componente raíz
      - `components`: librerías con `type`, `bom-ref`, `name`, `version`, `purl`, `scope`
      - `vulnerabilities`: bloque opcional de hallazgos CVE/CVSS v3.1 vinculados vía `affects`
    """
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    cdx_components: list[dict[str, Any]] = []
    seen_refs: set[str] = set()

    for comp in components:
        bom_ref = comp.purl
        if bom_ref in seen_refs:
            continue
        seen_refs.add(bom_ref)

        entry: dict[str, Any] = {
            "type": "library",
            "bom-ref": bom_ref,
            "name": comp.name,
            "version": comp.version,
            "scope": comp.scope,
            "purl": comp.purl,
            "properties": [
                {"name": "ecosystem", "value": comp.ecosystem},
                {"name": "source_manifest", "value": comp.source_file},
            ],
        }
        if comp.group:
            entry["group"] = comp.group
        cdx_components.append(entry)

    sbom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": TOOL_NAME,
                        "version": __version__,
                        "description": (
                            "Generador offline de SBOM CycloneDX 1.5 y auditor SCA "
                            "multi-ecosistema (PyPI, npm, Maven)"
                        ),
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": f"app:{project_name}@{project_version}",
                "name": project_name,
                "version": project_version,
            },
        },
        "components": cdx_components,
    }

    if findings:
        cdx_vulns: list[dict[str, Any]] = []
        for finding in findings:
            cwe_num = _parse_cwe_number(finding.cwe_id)
            vuln_entry: dict[str, Any] = {
                "id": finding.cve_id,
                "source": {"name": "NVD / Offline Advisory Catalog"},
                "ratings": [
                    {
                        "score": finding.cvss_score,
                        "severity": finding.severity.lower(),
                        "method": "CVSSv31",
                    }
                ],
                "description": finding.description,
                "recommendation": finding.remediation,
                "affects": [{"ref": finding.purl}],
            }
            if cwe_num is not None:
                vuln_entry["cwes"] = [cwe_num]
            cdx_vulns.append(vuln_entry)
        sbom["vulnerabilities"] = cdx_vulns

    return sbom


def save_sbom(sbom: dict[str, Any], output_path: Path) -> Path:
    """Guarda el SBOM CycloneDX 1.5 JSON en disco con codificación UTF-8."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(sbom, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return output_path
