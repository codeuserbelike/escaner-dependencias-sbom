"""CLI principal: Generador de SBOM CycloneDX 1.5 y Auditor Offline de Dependencias CVE.

Uso básico:
    python main.py
    python main.py --scan-dir /ruta/a/proyecto --fail-on-high
    python main.py --scan-dir samples --fail-on-critical
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from src.charts import generate_all_charts
from src.cve_auditor import audit_components, save_summary_json
from src.html_report import save_html_report
from src.parsers import discover_and_parse
from src.sbom import generate_cyclonedx_sbom, save_sbom

PROJECT_ROOT = Path(__file__).resolve().parent


def build_parser() -> argparse.ArgumentParser:
    """Construye el parser CLI con soporte de escaneo personalizado y CI gates."""
    parser = argparse.ArgumentParser(
        prog="escaner-dependencias-sbom",
        description=(
            "Escáner multi-ecosistema (PyPI, npm, Maven) que genera un SBOM "
            "CycloneDX 1.5 JSON, audita vulnerabilidades CVE offline y produce "
            "reportes visuales y puertas de calidad DevSecOps para CI/CD."
        ),
    )
    parser.add_argument(
        "--scan-dir",
        type=Path,
        default=PROJECT_ROOT / "samples",
        help="Directorio con manifiestos (requirements.txt, package.json, pom.xml). Default: samples/",
    )
    parser.add_argument(
        "--project-name",
        type=str,
        default="polyglot-banking-microservice",
        help="Nombre lógico del proyecto para la sección metadata del SBOM CycloneDX 1.5.",
    )
    parser.add_argument(
        "--sbom-out",
        type=Path,
        default=PROJECT_ROOT / "reports" / "sbom_cyclonedx.json",
        help="Ruta de salida para el SBOM CycloneDX 1.5 JSON.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=PROJECT_ROOT / "reports" / "resumen_sbom_cves.json",
        help="Ruta de salida para el resumen JSON de auditoría.",
    )
    parser.add_argument(
        "--html-out",
        type=Path,
        default=PROJECT_ROOT / "output" / "reporte_sbom_cves.html",
        help="Ruta de salida para el reporte HTML en modo oscuro.",
    )
    parser.add_argument(
        "--charts-dir",
        type=Path,
        default=PROJECT_ROOT / "docs" / "img",
        help="Directorio de salida para los 3 gráficos PNG.",
    )
    parser.add_argument(
        "--no-charts",
        action="store_true",
        help="Omite la generación de gráficos PNG (útil para validaciones rápidas en CI).",
    )
    parser.add_argument(
        "--fail-on-high",
        action="store_true",
        help="Devuelve código de salida 1 si existe al menos un CVE HIGH o CRITICAL.",
    )
    parser.add_argument(
        "--fail-on-critical",
        action="store_true",
        help="Devuelve código de salida 1 si existe al menos un CVE CRITICAL.",
    )
    return parser


def run_cli(argv: list[str] | None = None) -> int:
    """Ejecuta el pipeline completo de SBOM + auditoría CVE y devuelve exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    scan_dir = args.scan_dir.resolve()
    components, scanned_files = discover_and_parse(scan_dir)

    try:
        display_scan_dir = scan_dir.relative_to(PROJECT_ROOT).as_posix()
    except ValueError:
        display_scan_dir = str(scan_dir)

    summary = audit_components(
        components=components,
        scanned_files=scanned_files,
        scan_dir=display_scan_dir,
    )

    sbom = generate_cyclonedx_sbom(
        components=components,
        project_name=args.project_name,
        findings=summary.findings,
    )

    sbom_path = save_sbom(sbom, args.sbom_out)
    json_path = save_summary_json(summary, args.json_out)
    html_path = save_html_report(
        summary,
        args.html_out,
        sbom_serial=str(sbom.get("serialNumber", "")),
    )

    chart_paths: list[Path] = []
    if not args.no_charts:
        chart_paths = generate_all_charts(summary, args.charts_dir)

    print("=" * 72)
    print("  ESCANER DE DEPENDENCIAS & SBOM CYCLONEDX 1.5 — RESUMEN DE AUDITORIA")
    print("=" * 72)
    print(f"  Directorio analizado : {display_scan_dir}")
    print(f"  Manifiestos leidos   : {', '.join(scanned_files) if scanned_files else 'Ninguno'}")
    print(f"  Componentes SBOM     : {summary.total_components} "
          f"(PyPI: {summary.ecosystem_counts.get('pypi', 0)}, "
          f"npm: {summary.ecosystem_counts.get('npm', 0)}, "
          f"Maven: {summary.ecosystem_counts.get('maven', 0)})")
    print(f"  Libs vulnerables     : {summary.vulnerable_components} / {summary.total_components}")
    print(f"  Hallazgos CVE        : {summary.total_findings} "
          f"(CRITICAL: {summary.severity_counts.get('CRITICAL', 0)}, "
          f"HIGH: {summary.severity_counts.get('HIGH', 0)}, "
          f"MEDIUM: {summary.severity_counts.get('MEDIUM', 0)}, "
          f"LOW: {summary.severity_counts.get('LOW', 0)})")
    print(f"  Max CVSS v3.1        : {summary.max_cvss:.1f}")
    print(f"  Supply Chain Score   : {summary.security_score}/100 (Grado {summary.grade})")
    print("-" * 72)
    print(f"  SBOM CycloneDX 1.5   : {sbom_path}")
    print(f"  Resumen JSON         : {json_path}")
    print(f"  Reporte HTML         : {html_path}")
    if chart_paths:
        print(f"  Graficos PNG ({len(chart_paths)})     : {args.charts_dir}")
    print("=" * 72)

    critical_count = summary.severity_counts.get("CRITICAL", 0)
    high_count = summary.severity_counts.get("HIGH", 0)

    if args.fail_on_critical and critical_count > 0:
        print(
            f"[CI GATE FAIL] Se detectaron {critical_count} vulnerabilidades CRITICAL.",
            file=sys.stderr,
        )
        return 1

    if args.fail_on_high and (critical_count + high_count) > 0:
        print(
            f"[CI GATE FAIL] Se detectaron {critical_count} CRITICAL y {high_count} HIGH.",
            file=sys.stderr,
        )
        return 1

    return 0


def main() -> None:
    """Punto de entrada ejecutable."""
    raise SystemExit(run_cli())


if __name__ == "__main__":
    main()
