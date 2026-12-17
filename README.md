# Escáner de Dependencias Multi-Ecosistema & Generador SBOM CycloneDX 1.5

[![CI](https://github.com/codeuserbelike/escaner-dependencias-sbom/actions/workflows/ci.yml/badge.svg)](https://github.com/codeuserbelike/escaner-dependencias-sbom/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.14-3776AB?logo=python&logoColor=white)
![CycloneDX](https://img.shields.io/badge/SBOM-CycloneDX%201.5-0ea5e9)
![DevSecOps](https://img.shields.io/badge/Track-DevSecOps%20%26%20AppSec-ef4444)
![License](https://img.shields.io/badge/License-MIT-22c55e)

Herramienta **100% offline y reproducible** de **Software Supply Chain Security & SCA (Software Composition Analysis)** que analiza manifiestos reales de múltiples ecosistemas (`requirements.txt`, `package.json`, `pom.xml`), genera un **SBOM estándar CycloneDX 1.5 JSON** con identificadores **Package URL (PURL)**, audita versiones vulnerables contra un catálogo documentado de CVEs históricos con puntaje **CVSS v3.1** y expone **CI Security Gates** (`--fail-on-high` / `--fail-on-critical`) para pipelines DevSecOps.

> **¿Por qué importa este proyecto?** Más del 80% del código en aplicaciones modernas proviene de librerías de terceros. Tras incidentes como **Log4Shell (`CVE-2021-44228`)**, **Spring4Shell (`CVE-2022-22965`)** y **SolarWinds**, contar con inventarios automatizados **SBOM (Software Bill of Materials)** y controles **Shift-Left** en CI/CD se convirtió en un estándar crítico en banca, fintech y organizaciones reguladas (EO 14028, NIST SSDF, EU Cyber Resilience Act).

---

## Arquitectura del Pipeline DevSecOps

```mermaid
flowchart LR
    A["Manifiestos de Proyecto<br/>requirements.txt · package.json · pom.xml"] --> B["Parsers Multi-Ecosistema<br/>src/parsers.py · Sin xml.etree"]
    B --> C["Normalización & PURLs<br/>pkg:pypi · pkg:npm · pkg:maven"]
    C --> D["Generador SBOM<br/>CycloneDX 1.5 JSON"]
    C --> E["Motor SCA & SemVer<br/>Catálogo Offline CVSS v3.1"]
    E --> F["Supply Chain Score 0-100<br/>Grado A-F + JSON"]
    E --> G["Gráficos PNG + Reporte HTML<br/>Dark Mode XSS-Safe"]
    E --> H["CI Security Gate<br/>--fail-on-high / --fail-on-critical"]
```

---

## Características Principales

- **Parsers multi-ecosistema seguros (`src/parsers.py`):**
  - **PyPI (`requirements.txt`)**: soporta operadores (`==`, `>=`, `~=`, `<=`), extras (`uvicorn[standard]`), comentarios y marcadores PEP 508 (`; python_version >= "3.11"`), generando PURLs `pkg:pypi/<nombre>@<version>`.
  - **npm (`package.json`)**: analiza `dependencies` (`scope: required`) y `devDependencies` (`scope: optional`), limpia rangos SemVer (`^`, `~`) y soporta paquetes con scope (`@org/pkg`), generando PURLs `pkg:npm/<nombre>@<version>`.
  - **Maven (`pom.xml`)**: parser puro en Python con bloques regex (sin `xml.etree.ElementTree`, evitando riesgos XXE y alertas Bandit `B314`/`B405`), ignora comentarios XML, resuelve propiedades `${...}` de `<properties>` y genera PURLs `pkg:maven/<groupId>/<artifactId>@<version>`.
- **Generación de SBOM CycloneDX 1.5 JSON (`src/sbom.py`):** exporta `reports/sbom_cyclonedx.json` con `bomFormat`, `specVersion: "1.5"`, `serialNumber` (`urn:uuid:...`), `metadata`, `components` (`type: "library"`, `purl`, `scope`) y bloque `vulnerabilities` con calificaciones `CVSSv31` y referencias `CWE`.
- **Motor SCA & Comparador SemVer / PEP 440 (`src/cve_auditor.py`):** compara versiones con relleno de ceros (`5.4 == 5.4.0`, `2.13.4 < 2.13.4.2`) y pre-releases (`beta`, `rc`) contra un catálogo documentado de **17 CVEs históricos reales** (`src/advisory_db.py`), calculando el **Supply Chain Security Score (0–100, Grado A–F)**.
- **Reportes visuales y seguros (`src/charts.py`, `src/html_report.py`):** genera 3 gráficos PNG ejecutivos en modo oscuro y un reporte HTML (`output/reporte_sbom_cves.html`) con escape estricto anti-XSS (`html.escape`).
- **CI/CD & SAST Integrado (`.github/workflows/ci.yml`):** ejecuta pruebas unitarias con `pytest`, corre el pipeline end-to-end y valida el código fuente con **Bandit (`bandit -r src main.py -ll`)** con **0 hallazgos**.

---

## Resultados de la Auditoría (Microservicio Políglota Sintético `samples/`)

La auditoría por defecto evalúa una arquitectura políglota de ejemplo compuesta por 3 manifiestos (`requirements.txt`, `package.json`, `pom.xml`) que combinan librerías heredadas vulnerables con componentes actualizados:

| Métrica de Seguridad | Resultado |
| :--- | :--- |
| **Manifiestos escaneados** | `requirements.txt`, `package.json`, `pom.xml` (3 ecosistemas) |
| **Total de componentes SBOM** | **24 librerías** (PyPI: 10 · npm: 8 · Maven: 6) |
| **Componentes vulnerables / limpios** | **13 vulnerables (54.2%)** · **11 sin CVEs conocidos (45.8%)** |
| **Total de hallazgos CVE** | **14 CVEs** (`CRITICAL: 3` · `HIGH: 7` · `MEDIUM: 4` · `LOW: 0`) |
| **CVSS v3.1 máximo** | **10.0** (`CVE-2021-44228` — Log4Shell) |
| **Supply Chain Security Score** | **10 / 100 — Grado F** |

### Top Vulnerabilidades Detectadas

| CVE | Severidad | CVSS v3.1 | CWE | Componente (Versión) | Ecosistema | Versión Parche |
| :--- | :---: | :---: | :---: | :--- | :---: | :---: |
| **CVE-2021-44228** | `CRITICAL` | **10.0** | CWE-917 | `org.apache.logging.log4j:log4j-core` (`2.14.1`) | Maven | `>= 2.17.1` |
| **CVE-2020-14343** | `CRITICAL` | **9.8** | CWE-20 | `PyYAML` (`5.3.1`) | PyPI | `>= 5.4` |
| **CVE-2022-22965** | `CRITICAL` | **9.8** | CWE-94 | `org.springframework:spring-webmvc` (`5.3.17`) | Maven | `>= 5.3.18` |
| **CVE-2023-43804** | `HIGH` | **8.1** | CWE-200 | `urllib3` (`1.26.16`) | PyPI | `>= 1.26.17` |
| **CVE-2023-50447** | `HIGH` | **8.1** | CWE-94 | `Pillow` (`10.0.0`) | PyPI | `>= 10.2.0` |
| **CVE-2022-23529** | `HIGH` | **7.6** | CWE-20 | `jsonwebtoken` (`8.5.1`) | npm | `>= 9.0.0` |
| **CVE-2022-42003** | `HIGH` | **7.5** | CWE-502 | `com.fasterxml.jackson.core:jackson-databind` (`2.13.2`) | Maven | `>= 2.13.4.2` |
| **CVE-2024-26130** | `HIGH` | **7.5** | CWE-476 | `cryptography` (`41.0.3`) | PyPI | `>= 42.0.4` |
| **CVE-2020-8203** | `HIGH` | **7.4** | CWE-1321 | `lodash` (`4.17.18`) | npm | `>= 4.17.19` |
| **CVE-2021-23337** | `HIGH` | **7.2** | CWE-94 | `lodash` (`4.17.18`) | npm | `>= 4.17.21` |

---

## Visualizaciones Generadas

### 1. Inventario SBOM por Ecosistema (Componentes Seguros vs Vulnerables)
![Componentes por Ecosistema](docs/img/01_componentes_por_ecosistema.png)

### 2. Distribución de Hallazgos CVE por Severidad (CVSS v3.1)
![CVEs por Severidad CVSS](docs/img/02_cves_por_severidad_cvss.png)

### 3. Top 10 Vulnerabilidades Prioritarias por Puntaje CVSS v3.1
![Top Vulnerabilidades CVSS](docs/img/03_top_vulnerabilidades_cvss.png)

---

## Uso por Línea de Comandos (CLI)

### Instalación

```bash
git clone https://github.com/codeuserbelike/escaner-dependencias-sbom.git
cd escaner-dependencias-sbom
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# Linux / macOS:      source .venv/bin/activate
pip install -r requirements.txt
```

### Ejecución del Escáner

```bash
# 1. Auditar la muestra políglota incluida (genera SBOM, JSON, HTML y 3 PNGs)
python main.py

# 2. Auditar cualquier repositorio local propio
python main.py --scan-dir /ruta/a/mi-proyecto --project-name mi-servicio

# 3. Activar CI Security Gate (retorna exit code 1 si hay CVEs HIGH o CRITICAL)
python main.py --scan-dir /ruta/a/mi-proyecto --fail-on-high

# 4. Activar CI Security Gate estricto solo para CRITICAL (sin regenerar gráficos)
python main.py --scan-dir /ruta/a/mi-proyecto --fail-on-critical --no-charts
```

### Pruebas Unitarias y Análisis Estático (SAST)

```bash
python -m pytest -v
pip install bandit
bandit -r src main.py -ll
```

---

## Ejemplo de Salida SBOM (`reports/sbom_cyclonedx.json`)

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "serialNumber": "urn:uuid:995e2de9-f642-4c51-af6f-808ce1a49937",
  "version": 1,
  "metadata": {
    "timestamp": "2026-12-17T21:44:08Z",
    "tools": {
      "components": [
        {
          "type": "application",
          "name": "escaner-dependencias-sbom",
          "version": "1.0.0"
        }
      ]
    }
  },
  "components": [
    {
      "type": "library",
      "bom-ref": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
      "group": "org.apache.logging.log4j",
      "name": "log4j-core",
      "version": "2.14.1",
      "scope": "required",
      "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
    }
  ]
}
```

---

## Estructura del Proyecto

```text
escaner-dependencias-sbom/
├── .github/
│   ├── workflows/ci.yml          # CI: pytest + pipeline + Bandit SAST
│   └── dependabot.yml            # Actualizaciones automáticas de pip y Actions
├── docs/img/                     # 3 gráficos PNG de postura SBOM/CVE
├── output/                       # Reporte HTML dark-mode (ignorado por git)
├── reports/
│   ├── sbom_cyclonedx.json       # Inventario SBOM CycloneDX 1.5 JSON
│   └── resumen_sbom_cves.json    # Resumen estructurado de hallazgos y score
├── samples/                      # Microservicio políglota sintético vulnerable
│   ├── requirements.txt
│   ├── package.json
│   └── pom.xml
├── src/
│   ├── models.py                 # Dataclasses Component, Advisory, Finding, Summary
│   ├── parsers.py                # Parsers PyPI, npm, Maven (sin xml.etree) + PURLs
│   ├── advisory_db.py            # Catálogo offline documentado de 17 CVEs reales
│   ├── cve_auditor.py            # Comparador SemVer/PEP440 y motor de scoring
│   ├── sbom.py                   # Generador estándar CycloneDX 1.5 JSON
│   ├── charts.py                 # Visualizaciones PNG con Matplotlib
│   └── html_report.py            # Reporte HTML dark-mode con escape anti-XSS
├── tests/
│   └── test_sbom.py              # 6 pruebas unitarias con pytest
├── main.py                       # Punto de entrada CLI y CI Security Gates
├── GUIA_APRENDIZAJE.md           # Guía teórica DevSecOps + 9 preguntas de entrevista
├── requirements.txt
└── LICENSE
```

---

## Aviso Educativo y Alcance Offline

Este proyecto utiliza un **catálogo offline curado y determinista** de vulnerabilidades históricas reales con fines demostrativos, educativos y de reproducibilidad sin conexión a Internet. En entornos empresariales de producción debe complementarse con bases de datos actualizadas en tiempo real como **OSV.dev**, **NVD API v2**, **Trivy**, **Grype** o **OWASP Dependency-Track**.

Para profundizar en los fundamentos teóricos (SBOM CycloneDX vs SPDX, PURL, CVSS v3.1, SCA, CI Security Gates y preguntas técnicas de entrevista), consulta [`GUIA_APRENDIZAJE.md`](GUIA_APRENDIZAJE.md).

---

**Autor:** Orlando Mo Chen — Estudiante de Ingeniería de Sistemas, Universidad de Cartagena (Colombia) · Track de **Ciberseguridad & DevSecOps**.
