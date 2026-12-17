"""Pruebas unitarias para parsers multi-ecosistema, SBOM CycloneDX 1.5, auditor CVE y CI gate."""

from __future__ import annotations

import json
from pathlib import Path

from main import run_cli
from src.cve_auditor import (
    audit_components,
    compare_versions,
    is_version_affected,
    parse_version,
)
from src.html_report import render_html_report
from src.models import Component
from src.parsers import (
    discover_and_parse,
    parse_package_json,
    parse_pom_xml,
    parse_requirements_txt,
)
from src.sbom import generate_cyclonedx_sbom


def test_manifest_parsers_and_purls(tmp_path: Path) -> None:
    """Verifica el parseo de requirements.txt, package.json y pom.xml y el formato PURL."""
    req_file = tmp_path / "requirements.txt"
    req_file.write_text(
        "# Comentario inicial\n"
        "PyYAML==5.3.1\n"
        "requests>=2.28.0  # comentario inline\n"
        'uvicorn[standard]==0.32.0; python_version >= "3.11"\n'
        "-r extra.txt\n",
        encoding="utf-8",
    )

    pkg_file = tmp_path / "package.json"
    pkg_file.write_text(
        json.dumps(
            {
                "name": "demo-app",
                "dependencies": {
                    "lodash": "^4.17.18",
                    "axios": "~1.5.1",
                    "@scope/helper": "^2.3.4",
                },
                "devDependencies": {
                    "jest": "^29.7.0",
                },
            }
        ),
        encoding="utf-8",
    )

    pom_file = tmp_path / "pom.xml"
    pom_file.write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
        <project xmlns="http://maven.apache.org/POM/4.0.0">
            <properties>
                <log4j.version>2.14.1</log4j.version>
            </properties>
            <dependencies>
                <!--
                <dependency>
                    <groupId>fake.commented</groupId>
                    <artifactId>ignored-lib</artifactId>
                    <version>1.0.0</version>
                </dependency>
                -->
                <dependency>
                    <groupId>org.apache.logging.log4j</groupId>
                    <artifactId>log4j-core</artifactId>
                    <version>${log4j.version}</version>
                </dependency>
                <dependency>
                    <groupId>org.junit.jupiter</groupId>
                    <artifactId>junit-jupiter</artifactId>
                    <version>5.11.2</version>
                    <scope>test</scope>
                </dependency>
            </dependencies>
        </project>
        """,
        encoding="utf-8",
    )

    pypi_comps = parse_requirements_txt(req_file)
    npm_comps = parse_package_json(pkg_file)
    maven_comps = parse_pom_xml(pom_file)

    assert [c.purl for c in pypi_comps] == [
        "pkg:pypi/pyyaml@5.3.1",
        "pkg:pypi/requests@2.28.0",
        "pkg:pypi/uvicorn@0.32.0",
    ]

    npm_by_name = {c.name: c for c in npm_comps}
    assert npm_by_name["lodash"].purl == "pkg:npm/lodash@4.17.18"
    assert npm_by_name["lodash"].scope == "required"
    assert npm_by_name["axios"].version == "1.5.1"
    assert npm_by_name["@scope/helper"].purl == "pkg:npm/%40scope/helper@2.3.4"
    assert npm_by_name["jest"].scope == "optional"

    assert len(maven_comps) == 2
    assert maven_comps[0].purl == "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
    assert maven_comps[0].scope == "required"
    assert maven_comps[1].purl == "pkg:maven/org.junit.jupiter/junit-jupiter@5.11.2"
    assert maven_comps[1].scope == "optional"


def test_cyclonedx_1_5_sbom_structure() -> None:
    """Valida la estructura estándar CycloneDX 1.5 JSON y sus metadatos."""
    components = [
        Component(
            name="log4j-core",
            version="2.14.1",
            ecosystem="maven",
            group="org.apache.logging.log4j",
            purl="pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
            source_file="pom.xml",
            scope="required",
        ),
        Component(
            name="lodash",
            version="4.17.18",
            ecosystem="npm",
            purl="pkg:npm/lodash@4.17.18",
            source_file="package.json",
            scope="required",
        ),
    ]
    summary = audit_components(components, ["pom.xml", "package.json"], "test-dir")
    sbom = generate_cyclonedx_sbom(
        components,
        project_name="banking-demo",
        findings=summary.findings,
    )

    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.5"
    assert sbom["serialNumber"].startswith("urn:uuid:")
    assert sbom["version"] == 1
    assert "timestamp" in sbom["metadata"]
    assert sbom["metadata"]["tools"]["components"][0]["name"] == "escaner-dependencias-sbom"
    assert len(sbom["components"]) == 2

    for comp in sbom["components"]:
        assert comp["type"] == "library"
        assert comp["name"]
        assert comp["version"]
        assert comp["purl"].startswith("pkg:")
        assert comp["scope"] in {"required", "optional"}

    assert "vulnerabilities" in sbom
    vuln_ids = {v["id"] for v in sbom["vulnerabilities"]}
    assert "CVE-2021-44228" in vuln_ids
    assert "CVE-2021-23337" in vuln_ids


def test_version_comparator_and_cve_matching() -> None:
    """Comprueba el comparador SemVer/PEP440 y la detección precisa vs versiones parchadas."""
    assert parse_version("2.14.1") == (2, 14, 1)
    assert compare_versions("5.4", "5.4.0") == 0
    assert compare_versions("2.13.4", "2.13.4.2") == -1
    assert compare_versions("2.0.0-beta9", "2.0.0") == -1

    assert is_version_affected("2.14.1", "2.17.1", "2.0.0") is True
    assert is_version_affected("2.17.1", "2.17.1", "2.0.0") is False
    assert is_version_affected("4.17.20", "4.17.21") is True
    assert is_version_affected("4.17.21", "4.17.21") is False

    mixed_components = [
        # Vulnerables
        Component(
            name="log4j-core",
            version="2.14.1",
            ecosystem="maven",
            group="org.apache.logging.log4j",
            purl="pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
            source_file="pom.xml",
        ),
        Component(
            name="lodash",
            version="4.17.18",
            ecosystem="npm",
            purl="pkg:npm/lodash@4.17.18",
            source_file="package.json",
        ),
        Component(
            name="PyYAML",
            version="5.3.1",
            ecosystem="pypi",
            purl="pkg:pypi/pyyaml@5.3.1",
            source_file="requirements.txt",
        ),
        # Parchadas (no deben generar hallazgos)
        Component(
            name="log4j-core",
            version="2.17.1",
            ecosystem="maven",
            group="org.apache.logging.log4j",
            purl="pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1",
            source_file="pom_patched.xml",
        ),
        Component(
            name="lodash",
            version="4.17.21",
            ecosystem="npm",
            purl="pkg:npm/lodash@4.17.21",
            source_file="package_patched.json",
        ),
        Component(
            name="PyYAML",
            version="6.0.1",
            ecosystem="pypi",
            purl="pkg:pypi/pyyaml@6.0.1",
            source_file="requirements_patched.txt",
        ),
    ]

    summary = audit_components(mixed_components, ["mixed"], "mixed")
    detected_cves = {f.cve_id for f in summary.findings}

    assert "CVE-2021-44228" in detected_cves  # Log4Shell
    assert "CVE-2021-23337" in detected_cves  # lodash template command injection
    assert "CVE-2020-8203" in detected_cves   # lodash prototype pollution
    assert "CVE-2020-14343" in detected_cves  # PyYAML FullLoader RCE
    assert summary.vulnerable_components == 3
    assert summary.max_cvss == 10.0


def test_clean_manifests_zero_cves_score_100(tmp_path: Path) -> None:
    """Un proyecto con versiones parchadas debe reportar 0 CVEs y puntaje 100 (Grado A)."""
    (tmp_path / "requirements.txt").write_text(
        "PyYAML==6.0.2\nPillow==10.4.0\nurllib3==2.2.3\ncryptography==43.0.1\n"
        "Jinja2==3.1.4\nrequests==2.32.3\n",
        encoding="utf-8",
    )
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "clean-gateway",
                "dependencies": {
                    "lodash": "^4.17.21",
                    "axios": "^1.7.7",
                    "express": "^4.21.1",
                    "jsonwebtoken": "^9.0.2",
                },
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "pom.xml").write_text(
        """<project xmlns="http://maven.apache.org/POM/4.0.0">
            <dependencies>
                <dependency>
                    <groupId>org.apache.logging.log4j</groupId>
                    <artifactId>log4j-core</artifactId>
                    <version>2.23.1</version>
                </dependency>
                <dependency>
                    <groupId>org.postgresql</groupId>
                    <artifactId>postgresql</artifactId>
                    <version>42.7.4</version>
                </dependency>
            </dependencies>
        </project>""",
        encoding="utf-8",
    )

    components, scanned_files = discover_and_parse(tmp_path)
    summary = audit_components(components, scanned_files, str(tmp_path))

    assert len(scanned_files) == 3
    assert summary.total_components == 12
    assert summary.total_findings == 0
    assert summary.vulnerable_components == 0
    assert summary.security_score == 100
    assert summary.grade == "A"
    assert summary.max_cvss == 0.0


def test_html_report_xss_escaping() -> None:
    """Asegura que cualquier entrada maliciosa en manifiestos sea escapada contra XSS."""
    xss_payload = '<script>alert("xss")</script>'
    components = [
        Component(
            name=xss_payload,
            version="1.0.0",
            ecosystem="npm",
            purl=f"pkg:npm/{xss_payload}@1.0.0",
            source_file='bad"><img src=x onerror=alert(1)>',
        )
    ]
    summary = audit_components(components, [components[0].source_file], xss_payload)
    html_output = render_html_report(summary, sbom_serial=xss_payload)

    assert "<script>alert" not in html_output
    assert "<img src=x onerror=" not in html_output
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in html_output


def test_ci_gate_fail_on_high_and_critical(tmp_path: Path) -> None:
    """Verifica códigos de salida del CI Gate (--fail-on-high y --fail-on-critical)."""
    vuln_dir = tmp_path / "vuln"
    vuln_dir.mkdir()
    (vuln_dir / "requirements.txt").write_text("PyYAML==5.3.1\n", encoding="utf-8")

    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "requirements.txt").write_text("PyYAML==6.0.2\n", encoding="utf-8")

    out_dir = tmp_path / "out"

    exit_vuln_high = run_cli(
        [
            "--scan-dir",
            str(vuln_dir),
            "--sbom-out",
            str(out_dir / "sbom1.json"),
            "--json-out",
            str(out_dir / "res1.json"),
            "--html-out",
            str(out_dir / "rep1.html"),
            "--no-charts",
            "--fail-on-high",
        ]
    )
    assert exit_vuln_high == 1

    exit_vuln_crit = run_cli(
        [
            "--scan-dir",
            str(vuln_dir),
            "--sbom-out",
            str(out_dir / "sbom2.json"),
            "--json-out",
            str(out_dir / "res2.json"),
            "--html-out",
            str(out_dir / "rep2.html"),
            "--no-charts",
            "--fail-on-critical",
        ]
    )
    assert exit_vuln_crit == 1

    exit_clean = run_cli(
        [
            "--scan-dir",
            str(clean_dir),
            "--sbom-out",
            str(out_dir / "sbom3.json"),
            "--json-out",
            str(out_dir / "res3.json"),
            "--html-out",
            str(out_dir / "rep3.html"),
            "--no-charts",
            "--fail-on-high",
        ]
    )
    assert exit_clean == 0
    assert (out_dir / "sbom3.json").exists()
    assert (out_dir / "rep3.html").exists()
