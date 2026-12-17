"""Generación de gráficos PNG de postura Supply Chain Security (SBOM + CVE) con Matplotlib."""

from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch

from src.models import AuditSummary, ECOSYSTEM_LABELS, SEVERITY_ORDER

# Paleta oscura de alto contraste consistente con reportes DevSecOps / SCA
BG_COLOR = "#0f172a"
PANEL_COLOR = "#1e293b"
TEXT_COLOR = "#f8fafc"
MUTED_COLOR = "#94a3b8"
GRID_COLOR = "#334155"
SAFE_COLOR = "#22c55e"
VULN_COLOR = "#ef4444"

SEVERITY_COLORS: dict[str, str] = {
    "CRITICAL": "#ef4444",
    "HIGH": "#f97316",
    "MEDIUM": "#eab308",
    "LOW": "#38bdf8",
}


def _style_axes(ax: plt.Axes, fig: plt.Figure) -> None:
    """Aplica estilo oscuro uniforme a la figura y los ejes."""
    fig.patch.set_facecolor(BG_COLOR)
    ax.set_facecolor(PANEL_COLOR)
    ax.tick_params(colors=TEXT_COLOR, labelsize=10)
    for spine in ("top", "right"):
        ax.spines[spine].set_visible(False)
    for spine in ("bottom", "left"):
        ax.spines[spine].set_color(GRID_COLOR)


def _score_color(score: int) -> str:
    """Devuelve color semántico según el Supply Chain Security Score (0-100)."""
    if score >= 80:
        return "#22c55e"
    if score >= 60:
        return "#eab308"
    if score >= 40:
        return "#f97316"
    return "#ef4444"


def _short_component_name(name: str) -> str:
    """Acorta nombres Maven `group:artifact` para etiquetas legibles en gráficos."""
    return name.split(":", 1)[-1] if ":" in name else name


def generate_ecosystem_chart(summary: AuditSummary, output_path: Path) -> Path:
    """Gráfico 1: Componentes SBOM seguros vs vulnerables por ecosistema."""
    ecosystems = ["pypi", "npm", "maven"]
    labels = [ECOSYSTEM_LABELS[eco] for eco in ecosystems]
    totals = [summary.ecosystem_counts.get(eco, 0) for eco in ecosystems]
    vulnerable = [summary.ecosystem_vulnerable_counts.get(eco, 0) for eco in ecosystems]
    clean = [max(0, t - v) for t, v in zip(totals, vulnerable)]

    fig, ax = plt.subplots(figsize=(9.5, 5.4), dpi=150)
    _style_axes(ax, fig)

    x_positions = list(range(len(ecosystems)))
    bar_width = 0.34

    bars_clean = ax.bar(
        [x - bar_width / 2 for x in x_positions],
        clean,
        width=bar_width,
        color=SAFE_COLOR,
        edgecolor="#14532d",
        linewidth=0.8,
        label="Componentes sin CVEs conocidos",
        zorder=3,
    )
    bars_vuln = ax.bar(
        [x + bar_width / 2 for x in x_positions],
        vulnerable,
        width=bar_width,
        color=VULN_COLOR,
        edgecolor="#7f1d1d",
        linewidth=0.8,
        label="Componentes vulnerables (con CVE)",
        zorder=3,
    )

    ax.grid(axis="y", color=GRID_COLOR, linestyle="--", alpha=0.55, zorder=0)
    ax.set_xticks(x_positions)
    ax.set_xticklabels(labels, fontsize=11, fontweight="bold", color=TEXT_COLOR)
    ax.set_ylabel("Número de componentes SBOM", fontsize=11, color=TEXT_COLOR, labelpad=10)

    max_height = max(clean + vulnerable + [1])
    ax.set_ylim(0, max_height * 1.32)

    for bar in bars_clean:
        val = int(bar.get_height())
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            val + max_height * 0.03,
            f"{val}",
            ha="center",
            va="bottom",
            color=SAFE_COLOR,
            fontsize=11,
            fontweight="bold",
        )

    for idx, bar in enumerate(bars_vuln):
        val = int(bar.get_height())
        cve_count = summary.ecosystem_findings.get(ecosystems[idx], 0)
        suffix = f" ({cve_count} CVEs)" if cve_count > 0 else ""
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            val + max_height * 0.03,
            f"{val}{suffix}",
            ha="center",
            va="bottom",
            color="#fca5a5" if val > 0 else MUTED_COLOR,
            fontsize=10,
            fontweight="bold",
        )

    vuln_pct = (
        (summary.vulnerable_components / summary.total_components) * 100
        if summary.total_components
        else 0.0
    )
    ax.set_title(
        "Inventario SBOM CycloneDX 1.5 — Componentes por Ecosistema",
        fontsize=13.5,
        fontweight="bold",
        color=TEXT_COLOR,
        pad=32,
        loc="left",
    )
    ax.text(
        0.0,
        1.03,
        (
            f"Total: {summary.total_components} librerías analizadas  |  "
            f"Vulnerables: {summary.vulnerable_components} ({vuln_pct:.1f}%)  |  "
            f"Manifiestos: {len(summary.scanned_files)}"
        ),
        transform=ax.transAxes,
        fontsize=9.5,
        color=MUTED_COLOR,
        ha="left",
        va="bottom",
    )

    legend = ax.legend(
        frameon=True,
        facecolor=BG_COLOR,
        edgecolor=GRID_COLOR,
        labelcolor=TEXT_COLOR,
        fontsize=9.5,
        loc="upper right",
    )
    legend.get_frame().set_alpha(0.95)

    plt.tight_layout()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, dpi=150, facecolor=BG_COLOR)
    plt.close(fig)
    return output_path


def generate_severity_chart(summary: AuditSummary, output_path: Path) -> Path:
    """Gráfico 2: Distribución de hallazgos CVE por nivel de severidad CVSS v3.1."""
    severities = list(SEVERITY_ORDER)
    counts = [summary.severity_counts.get(sev, 0) for sev in severities]
    colors = [SEVERITY_COLORS[sev] for sev in severities]
    total = sum(counts)

    fig, ax = plt.subplots(figsize=(9.5, 5.4), dpi=150)
    _style_axes(ax, fig)

    bars = ax.bar(
        severities,
        counts,
        width=0.54,
        color=colors,
        edgecolor="#0f172a",
        linewidth=1.0,
        zorder=3,
    )
    ax.grid(axis="y", color=GRID_COLOR, linestyle="--", alpha=0.55, zorder=0)
    ax.set_ylabel("Cantidad de hallazgos CVE", fontsize=11, color=TEXT_COLOR, labelpad=10)
    ax.set_xlabel("Severidad CVSS v3.1", fontsize=11, color=TEXT_COLOR, labelpad=8)

    max_count = max(counts + [1])
    ax.set_ylim(0, max_count * 1.38)

    for bar, count in zip(bars, counts):
        pct = (count / total * 100) if total else 0.0
        label = f"{count} ({pct:.0f}%)" if total else "0"
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            count + max_count * 0.035,
            label,
            ha="center",
            va="bottom",
            color=TEXT_COLOR,
            fontsize=10.5,
            fontweight="bold",
        )

    # Recuadro de KPI de postura en la esquina superior derecha
    score_col = _score_color(summary.security_score)
    kpi_text = (
        f"Supply Chain Score: {summary.security_score}/100 (Grado {summary.grade})\n"
        f"Total CVEs: {summary.total_findings}   |   Max CVSS: {summary.max_cvss:.1f}"
    )
    ax.text(
        0.98,
        0.94,
        kpi_text,
        transform=ax.transAxes,
        ha="right",
        va="top",
        fontsize=9.5,
        fontweight="bold",
        color=TEXT_COLOR,
        bbox={
            "boxstyle": "round,pad=0.55",
            "facecolor": BG_COLOR,
            "edgecolor": score_col,
            "linewidth": 1.6,
        },
    )

    ax.set_title(
        "Distribución de Vulnerabilidades CVE por Severidad (CVSS v3.1)",
        fontsize=13.5,
        fontweight="bold",
        color=TEXT_COLOR,
        pad=18,
        loc="left",
    )

    plt.tight_layout()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, dpi=150, facecolor=BG_COLOR)
    plt.close(fig)
    return output_path


def generate_top_cves_chart(
    summary: AuditSummary,
    output_path: Path,
    top_n: int = 10,
) -> Path:
    """Gráfico 3: Top vulnerabilidades detectadas ordenadas por puntaje CVSS v3.1."""
    top_findings = summary.findings[:top_n]

    fig, ax = plt.subplots(figsize=(10.5, 6.2), dpi=150)
    _style_axes(ax, fig)

    if not top_findings:
        ax.text(
            0.5,
            0.5,
            "0 vulnerabilidades CVE detectadas\nSupply Chain Security Score: 100/100 (Grado A)",
            transform=ax.transAxes,
            ha="center",
            va="center",
            fontsize=13,
            fontweight="bold",
            color=SAFE_COLOR,
        )
        ax.set_xticks([])
        ax.set_yticks([])
    else:
        ordered = list(reversed(top_findings))
        labels = [
            f"{f.cve_id}  ·  {_short_component_name(f.component_name)} {f.component_version}"
            for f in ordered
        ]
        scores = [f.cvss_score for f in ordered]
        colors = [SEVERITY_COLORS.get(f.severity, MUTED_COLOR) for f in ordered]
        y_pos = list(range(len(ordered)))

        bars = ax.barh(
            y_pos,
            scores,
            height=0.62,
            color=colors,
            edgecolor="#0f172a",
            linewidth=0.8,
            zorder=3,
        )

        # Líneas de referencia de umbrales oficiales CVSS v3.1
        ax.axvline(7.0, color="#f97316", linestyle="--", linewidth=1.1, alpha=0.75, zorder=2)
        ax.axvline(9.0, color="#ef4444", linestyle="--", linewidth=1.1, alpha=0.80, zorder=2)
        ax.text(7.08, -0.72, "High (7.0)", color="#fdba74", fontsize=8.5, va="bottom")
        ax.text(9.08, -0.72, "Critical (9.0)", color="#fca5a5", fontsize=8.5, va="bottom")

        ax.grid(axis="x", color=GRID_COLOR, linestyle="--", alpha=0.5, zorder=0)
        ax.set_yticks(y_pos)
        ax.set_yticklabels(labels, fontsize=9.5, fontweight="bold", color=TEXT_COLOR)
        ax.set_xlim(0, 12.8)
        ax.set_ylim(-0.90, len(ordered) - 0.35)
        ax.set_xlabel("Puntaje Base CVSS v3.1 (0.0 — 10.0)", fontsize=10.5, color=TEXT_COLOR, labelpad=8)

        for bar, finding in zip(bars, ordered):
            ax.text(
                finding.cvss_score + 0.16,
                bar.get_y() + bar.get_height() / 2,
                f"{finding.cvss_score:.1f}  [{finding.cwe_id}]",
                va="center",
                ha="left",
                color=TEXT_COLOR,
                fontsize=9.2,
                fontweight="bold",
            )

        legend_handles = [
            Patch(facecolor=SEVERITY_COLORS["CRITICAL"], label="CRITICAL (9.0–10.0)"),
            Patch(facecolor=SEVERITY_COLORS["HIGH"], label="HIGH (7.0–8.9)"),
            Patch(facecolor=SEVERITY_COLORS["MEDIUM"], label="MEDIUM (4.0–6.9)"),
        ]
        ax.legend(
            handles=legend_handles,
            loc="lower left",
            bbox_to_anchor=(0.0, 1.015),
            ncol=3,
            frameon=False,
            labelcolor=TEXT_COLOR,
            fontsize=8.8,
            handlelength=1.4,
            columnspacing=1.4,
        )

    ax.set_title(
        f"Top {min(top_n, len(top_findings))} Vulnerabilidades Prioritarias por CVSS v3.1",
        fontsize=13.5,
        fontweight="bold",
        color=TEXT_COLOR,
        pad=32,
        loc="left",
    )

    plt.tight_layout()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, dpi=150, facecolor=BG_COLOR)
    plt.close(fig)
    return output_path


def generate_all_charts(summary: AuditSummary, charts_dir: Path) -> list[Path]:
    """Genera los 3 gráficos PNG del reporte de seguridad de cadena de suministro."""
    charts_dir.mkdir(parents=True, exist_ok=True)
    return [
        generate_ecosystem_chart(
            summary, charts_dir / "01_componentes_por_ecosistema.png"
        ),
        generate_severity_chart(
            summary, charts_dir / "02_cves_por_severidad_cvss.png"
        ),
        generate_top_cves_chart(
            summary, charts_dir / "03_top_vulnerabilidades_cvss.png"
        ),
    ]
