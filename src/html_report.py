"""Generador de reporte HTML en modo oscuro con escape estricto anti-XSS."""

from __future__ import annotations

import html
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src import TOOL_NAME, __version__
from src.models import AuditSummary, ECOSYSTEM_LABELS


def _esc(value: Any) -> str:
    """Escapa de forma segura cualquier cadena dinámica para prevenir XSS."""
    return html.escape(str(value), quote=True)


def _severity_badge_class(severity: str) -> str:
    """Mapea severidad CVSS a clase CSS semántica."""
    mapping = {
        "CRITICAL": "badge-critical",
        "HIGH": "badge-high",
        "MEDIUM": "badge-medium",
        "LOW": "badge-low",
    }
    return mapping.get(severity.upper(), "badge-low")


def _score_accent_color(score: int) -> str:
    """Devuelve color hex de acento según puntaje 0-100."""
    if score >= 80:
        return "#22c55e"
    if score >= 60:
        return "#eab308"
    if score >= 40:
        return "#f97316"
    return "#ef4444"


def render_html_report(
    summary: AuditSummary,
    sbom_serial: str = "",
) -> str:
    """Renderiza el reporte HTML completo (modo oscuro) del inventario SBOM y CVEs."""
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    score_color = _score_accent_color(summary.security_score)

    # Mapa de PURLs vulnerables para etiquetar inventario SBOM
    vuln_purls = {f.purl for f in summary.findings}

    # Tarjetas por ecosistema
    eco_cards_html: list[str] = []
    for eco in ("pypi", "npm", "maven"):
        total = summary.ecosystem_counts.get(eco, 0)
        vuln = summary.ecosystem_vulnerable_counts.get(eco, 0)
        cves = summary.ecosystem_findings.get(eco, 0)
        clean = max(0, total - vuln)
        pct_clean = int(round((clean / total) * 100)) if total else 100
        eco_cards_html.append(
            f"""
            <div class="eco-card">
              <div class="eco-header">
                <span class="eco-name">{_esc(ECOSYSTEM_LABELS[eco])}</span>
                <span class="eco-total">{total} libs</span>
              </div>
              <div class="progress-track">
                <div class="progress-fill" style="width: {pct_clean}%;"></div>
              </div>
              <div class="eco-meta">
                <span class="text-ok">Seguros: {clean}</span>
                <span class="text-vuln">Vulnerables: {vuln} ({cves} CVEs)</span>
              </div>
            </div>
            """
        )

    # Filas de hallazgos CVE
    if summary.findings:
        finding_rows: list[str] = []
        for f in summary.findings:
            badge_cls = _severity_badge_class(f.severity)
            finding_rows.append(
                f"""
                <tr>
                  <td class="mono nowrap"><strong>{_esc(f.cve_id)}</strong><br>
                    <span class="muted small">{_esc(f.cwe_id)}</span>
                  </td>
                  <td><span class="badge {badge_cls}">{_esc(f.severity)}</span></td>
                  <td class="mono cvss-cell">{f.cvss_score:.1f}</td>
                  <td>
                    <div class="comp-title">{_esc(f.component_name)} <span class="mono version-pill">{_esc(f.component_version)}</span></div>
                    <div class="muted small mono">{_esc(f.purl)}</div>
                    <div class="muted small">Origen: {_esc(f.source_file)} ({_esc(f.scope)})</div>
                  </td>
                  <td>
                    <div class="finding-title">{_esc(f.title)}</div>
                    <div class="finding-desc">{_esc(f.description)}</div>
                  </td>
                  <td>
                    <div class="fixed-ver">Parche: <span class="mono">&gt;= {_esc(f.fixed_version)}</span></div>
                    <code class="remediation-cmd">{_esc(f.remediation)}</code>
                  </td>
                </tr>
                """
            )
        findings_tbody = "\n".join(finding_rows)
    else:
        findings_tbody = (
            '<tr><td colspan="6" class="empty-state">'
            "No se detectaron vulnerabilidades CVE conocidas en los manifiestos analizados."
            "</td></tr>"
        )

    # Filas de inventario SBOM
    component_rows: list[str] = []
    for comp in summary.components:
        is_vuln = comp.purl in vuln_purls
        status_badge = (
            '<span class="badge badge-critical">VULNERABLE</span>'
            if is_vuln
            else '<span class="badge badge-ok">SIN CVES</span>'
        )
        display_name = (
            f"{comp.group}:{comp.name}"
            if comp.ecosystem == "maven" and comp.group
            else comp.name
        )
        component_rows.append(
            f"""
            <tr>
              <td>{_esc(display_name)}</td>
              <td class="mono">{_esc(comp.version)}</td>
              <td>{_esc(ECOSYSTEM_LABELS.get(comp.ecosystem, comp.ecosystem))}</td>
              <td class="mono small">{_esc(comp.purl)}</td>
              <td class="mono small">{_esc(comp.scope)}</td>
              <td class="mono small">{_esc(comp.source_file)}</td>
              <td>{status_badge}</td>
            </tr>
            """
        )
    components_tbody = "\n".join(component_rows) or (
        '<tr><td colspan="7" class="empty-state">No se encontraron componentes en los manifiestos.</td></tr>'
    )

    scanned_list = ", ".join(_esc(p) for p in summary.scanned_files) or "Ninguno"
    serial_line = (
        f"<span><strong>SBOM Serial:</strong> <code class='inline-code'>{_esc(sbom_serial)}</code></span>"
        if sbom_serial
        else ""
    )

    return f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Reporte de Seguridad de Cadena de Suministro — SBOM CycloneDX 1.5 &amp; CVEs</title>
  <style>
    :root {{
      --bg: #0f172a;
      --panel: #1e293b;
      --panel-alt: #162033;
      --border: #334155;
      --text: #f8fafc;
      --muted: #94a3b8;
      --critical: #ef4444;
      --high: #f97316;
      --medium: #eab308;
      --low: #38bdf8;
      --ok: #22c55e;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
      padding: 28px 20px 48px;
    }}
    .container {{ max-width: 1280px; margin: 0 auto; }}
    header {{
      background: linear-gradient(135deg, #1e293b 0%, #0f172a 100%);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 24px 28px;
      margin-bottom: 24px;
    }}
    .eyebrow {{
      text-transform: uppercase;
      letter-spacing: 0.09em;
      font-size: 0.78rem;
      color: var(--low);
      font-weight: 700;
      margin-bottom: 6px;
    }}
    h1 {{ margin: 0 0 10px; font-size: 1.75rem; }}
    h2 {{
      margin: 30px 0 14px;
      font-size: 1.2rem;
      border-left: 4px solid var(--low);
      padding-left: 12px;
    }}
    .meta-bar {{
      display: flex;
      flex-wrap: wrap;
      gap: 14px 24px;
      font-size: 0.88rem;
      color: var(--muted);
    }}
    .inline-code {{
      background: #0b1220;
      border: 1px solid var(--border);
      border-radius: 5px;
      padding: 2px 6px;
      color: #e2e8f0;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.82rem;
    }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 16px;
      margin-bottom: 24px;
    }}
    .kpi-card {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 18px 20px;
    }}
    .kpi-label {{ font-size: 0.82rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }}
    .kpi-value {{ font-size: 2rem; font-weight: 800; margin: 6px 0 4px; }}
    .kpi-sub {{ font-size: 0.84rem; color: var(--muted); }}
    .eco-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
      gap: 16px;
      margin-bottom: 24px;
    }}
    .eco-card {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px 18px;
    }}
    .eco-header {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; }}
    .eco-name {{ font-weight: 700; font-size: 1rem; }}
    .eco-total {{ color: var(--muted); font-size: 0.86rem; }}
    .progress-track {{
      background: #3f1d24;
      height: 10px;
      border-radius: 999px;
      overflow: hidden;
      margin-bottom: 10px;
    }}
    .progress-fill {{ background: var(--ok); height: 100%; border-radius: 999px; }}
    .eco-meta {{ display: flex; justify-content: space-between; font-size: 0.85rem; }}
    .text-ok {{ color: #86efac; font-weight: 600; }}
    .text-vuln {{ color: #fca5a5; font-weight: 600; }}
    .table-wrap {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      overflow-x: auto;
    }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
    thead th {{
      text-align: left;
      padding: 13px 14px;
      background: var(--panel-alt);
      color: var(--muted);
      font-size: 0.78rem;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      border-bottom: 1px solid var(--border);
    }}
    tbody td {{
      padding: 13px 14px;
      border-bottom: 1px solid #263449;
      vertical-align: top;
    }}
    tbody tr:last-child td {{ border-bottom: none; }}
    tbody tr:hover {{ background: rgba(56, 189, 248, 0.04); }}
    .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
    .small {{ font-size: 0.8rem; }}
    .muted {{ color: var(--muted); }}
    .nowrap {{ white-space: nowrap; }}
    .cvss-cell {{ font-size: 1.05rem; font-weight: 800; }}
    .version-pill {{
      background: #0f172a;
      border: 1px solid var(--border);
      border-radius: 5px;
      padding: 1px 6px;
      font-size: 0.8rem;
      color: #cbd5e1;
    }}
    .comp-title {{ font-weight: 700; margin-bottom: 3px; }}
    .finding-title {{ font-weight: 700; margin-bottom: 4px; color: #f1f5f9; }}
    .finding-desc {{ font-size: 0.84rem; color: #cbd5e1; }}
    .fixed-ver {{ font-size: 0.84rem; color: #86efac; font-weight: 600; margin-bottom: 5px; }}
    .remediation-cmd {{
      display: block;
      background: #0b1220;
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 6px 8px;
      font-size: 0.78rem;
      color: #bae6fd;
      white-space: pre-wrap;
      word-break: break-word;
    }}
    .badge {{
      display: inline-block;
      padding: 3px 9px;
      border-radius: 999px;
      font-size: 0.74rem;
      font-weight: 800;
      letter-spacing: 0.04em;
    }}
    .badge-critical {{ background: rgba(239, 68, 68, 0.18); color: #fca5a5; border: 1px solid #ef4444; }}
    .badge-high {{ background: rgba(249, 115, 22, 0.18); color: #fdba74; border: 1px solid #f97316; }}
    .badge-medium {{ background: rgba(234, 179, 8, 0.18); color: #fde047; border: 1px solid #eab308; }}
    .badge-low {{ background: rgba(56, 189, 248, 0.18); color: #7dd3fc; border: 1px solid #38bdf8; }}
    .badge-ok {{ background: rgba(34, 197, 94, 0.16); color: #86efac; border: 1px solid #22c55e; }}
    .empty-state {{ text-align: center; padding: 28px; color: #86efac; font-weight: 600; }}
    footer {{
      margin-top: 32px;
      padding-top: 16px;
      border-top: 1px solid var(--border);
      font-size: 0.82rem;
      color: var(--muted);
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 10px;
    }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div class="eyebrow">DevSecOps &amp; Software Supply Chain Security · CycloneDX 1.5</div>
      <h1>Reporte de Auditoría SBOM y Vulnerabilidades CVE</h1>
      <div class="meta-bar">
        <span><strong>Directorio auditado:</strong> <code class="inline-code">{_esc(summary.scan_dir)}</code></span>
        <span><strong>Manifiestos:</strong> {scanned_list}</span>
        <span><strong>Generado:</strong> {_esc(generated_at)}</span>
        {serial_line}
      </div>
    </header>

    <section class="kpi-grid">
      <div class="kpi-card" style="border-top: 3px solid {score_color};">
        <div class="kpi-label">Supply Chain Score</div>
        <div class="kpi-value" style="color: {score_color};">{summary.security_score}/100</div>
        <div class="kpi-sub">Calificación global: <strong>Grado {_esc(summary.grade)}</strong></div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Componentes SBOM</div>
        <div class="kpi-value">{summary.total_components}</div>
        <div class="kpi-sub">{summary.vulnerable_components} vulnerables · {summary.total_components - summary.vulnerable_components} sin CVEs</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Hallazgos CVE</div>
        <div class="kpi-value" style="color: #fca5a5;">{summary.total_findings}</div>
        <div class="kpi-sub">
          CRIT: {summary.severity_counts.get('CRITICAL', 0)} ·
          HIGH: {summary.severity_counts.get('HIGH', 0)} ·
          MED: {summary.severity_counts.get('MEDIUM', 0)} ·
          LOW: {summary.severity_counts.get('LOW', 0)}
        </div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">CVSS v3.1 Máximo</div>
        <div class="kpi-value" style="color: {'#ef4444' if summary.max_cvss >= 9.0 else '#f97316' if summary.max_cvss >= 7.0 else '#22c55e'};">{summary.max_cvss:.1f}</div>
        <div class="kpi-sub">Escala estándar NVD (0.0 – 10.0)</div>
      </div>
    </section>

    <h2>Cobertura por Ecosistema</h2>
    <section class="eco-grid">
      {"".join(eco_cards_html)}
    </section>

    <h2>Hallazgos CVE Priorizados y Plan de Remediación</h2>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>CVE / CWE</th>
            <th>Severidad</th>
            <th>CVSS</th>
            <th>Componente &amp; PURL</th>
            <th>Descripción del Riesgo</th>
            <th>Remediación Recomendada</th>
          </tr>
        </thead>
        <tbody>
          {findings_tbody}
        </tbody>
      </table>
    </div>

    <h2>Inventario Completo SBOM (CycloneDX 1.5)</h2>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Componente</th>
            <th>Versión</th>
            <th>Ecosistema</th>
            <th>Package URL (PURL)</th>
            <th>Scope</th>
            <th>Manifiesto</th>
            <th>Estado</th>
          </tr>
        </thead>
        <tbody>
          {components_tbody}
        </tbody>
      </table>
    </div>

    <footer>
      <span>Generado por <strong>{_esc(TOOL_NAME)} v{_esc(__version__)}</strong> — Proyecto educativo offline de portafolio DevSecOps (Orlando Mo Chen).</span>
      <span>Nota: Catálogo CVE offline reproducible; en producción integrar con OSV.dev / NVD / Trivy / Grype.</span>
    </footer>
  </div>
</body>
</html>
"""


def save_html_report(
    summary: AuditSummary,
    output_path: Path,
    sbom_serial: str = "",
) -> Path:
    """Escribe el reporte HTML en disco en formato UTF-8."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    html_content = render_html_report(summary, sbom_serial=sbom_serial)
    output_path.write_text(html_content, encoding="utf-8")
    return output_path
