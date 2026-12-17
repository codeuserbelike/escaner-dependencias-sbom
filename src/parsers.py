"""Parsers multi-ecosistema (PyPI, npm, Maven) y generador de Package URLs (PURL).

Todos los parsers utilizan exclusivamente la biblioteca estándar de Python sin
invocar `xml.etree.ElementTree`, evitando riesgos de XXE / expansión de entidades
y manteniendo compatibilidad limpia con análisis estático SAST (Bandit).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from src.models import Component

IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        "node_modules",
        "output",
        "reports",
        "dist",
        "build",
        "target",
    }
)

# Expresión regular para líneas de requirements.txt (PEP 508 simplificado)
_REQ_LINE_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)"
    r"(?:\[[^\]]*\])?"
    r"\s*(==|>=|<=|~=|!=|>|<)\s*"
    r"([0-9][A-Za-z0-9._+-]*)"
)

# Versión semántica inicial dentro de rangos npm (^4.17.18, ~1.5.1, >=2.0.0 <3.0.0)
_NPM_VERSION_RE = re.compile(r"([0-9]+(?:\.[0-9]+)*(?:-[A-Za-z0-9.-]+)?)")

# Patrones para bloques XML de Maven pom.xml (sin xml.etree)
_XML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_BUILD_BLOCK_RE = re.compile(r"<build\b[^>]*>.*?</build>", re.DOTALL)
_DEP_MGMT_BLOCK_RE = re.compile(
    r"<dependencyManagement\b[^>]*>.*?</dependencyManagement>", re.DOTALL
)
_PARENT_BLOCK_RE = re.compile(r"<parent\b[^>]*>.*?</parent>", re.DOTALL)
_PROPERTIES_BLOCK_RE = re.compile(r"<properties\b[^>]*>(.*?)</properties>", re.DOTALL)
_PROPERTY_TAG_RE = re.compile(r"<([A-Za-z0-9_.-]+)>([^<]*)</\1>")
_DEPENDENCIES_BLOCK_RE = re.compile(
    r"<dependencies\b[^>]*>(.*?)</dependencies>", re.DOTALL
)
_DEPENDENCY_BLOCK_RE = re.compile(
    r"<dependency\b[^>]*>(.*?)</dependency>", re.DOTALL
)
_PROP_PLACEHOLDER_RE = re.compile(r"\$\{([A-Za-z0-9_.-]+)\}")


def normalize_pypi_name(name: str) -> str:
    """Normaliza nombres de paquetes PyPI según PEP 503."""
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def build_purl(ecosystem: str, name: str, version: str, group: str = "") -> str:
    """Construye un Package URL (PURL) conforme a la especificación purl-spec."""
    eco = ecosystem.lower().strip()
    clean_version = version.strip()

    if eco == "pypi":
        normalized = normalize_pypi_name(name)
        return f"pkg:pypi/{normalized}@{clean_version}"

    if eco == "npm":
        clean_name = name.strip()
        if clean_name.startswith("@") and "/" in clean_name:
            scope_part, pkg_part = clean_name.split("/", 1)
            encoded_scope = "%40" + scope_part.lstrip("@")
            return f"pkg:npm/{encoded_scope}/{pkg_part}@{clean_version}"
        return f"pkg:npm/{clean_name}@{clean_version}"

    if eco == "maven":
        clean_group = group.strip()
        clean_artifact = name.strip()
        if clean_group:
            return f"pkg:maven/{clean_group}/{clean_artifact}@{clean_version}"
        return f"pkg:maven/{clean_artifact}@{clean_version}"

    return f"pkg:{eco}/{name.strip()}@{clean_version}"


def parse_requirements_txt(path: Path | str) -> list[Component]:
    """Parsea un archivo Python `requirements.txt` y genera PURLs `pkg:pypi/...`.

    Ignora comentarios (`#`), líneas en blanco, directivas (`-r`, `-e`, `--index-url`)
    y marcadores de entorno (`; python_version >= "3.11"`). Soporta operadores
    `==`, `>=`, `<=`, `~=`, `>` y extras como `uvicorn[standard]==0.32.0`.
    """
    file_path = Path(path)
    content = file_path.read_text(encoding="utf-8")
    components: list[Component] = []

    for raw_line in content.splitlines():
        # Eliminar comentarios inline y marcadores de entorno PEP 508
        line = raw_line.split("#", 1)[0].split(";", 1)[0].strip()
        if not line or line.startswith("-"):
            continue

        match = _REQ_LINE_RE.match(line)
        if not match:
            continue

        name, operator, version = match.group(1), match.group(2), match.group(3)
        # Eliminar posibles comas finales de rangos múltiples (ej. >=2.28.0,<3.0)
        clean_version = version.rstrip(",")
        purl = build_purl("pypi", name, clean_version)
        components.append(
            Component(
                name=name,
                version=clean_version,
                ecosystem="pypi",
                purl=purl,
                source_file=file_path.name,
                scope="required",
                raw_spec=f"{operator}{clean_version}",
            )
        )

    return components


def _clean_npm_version(raw_spec: str) -> str | None:
    """Limpia prefijos `^`, `~`, comparadores y devuelve la versión base npm."""
    spec = raw_spec.strip()
    if not spec or spec.startswith(("git+", "http://", "https://", "file:", "workspace:")):
        return None
    if spec in ("*", "latest", "next"):
        return None

    stripped = re.sub(r"^[~^=<>v\s]+", "", spec)
    match = _NPM_VERSION_RE.search(stripped)
    if not match:
        return None
    return match.group(1)


def parse_package_json(path: Path | str) -> list[Component]:
    """Parsea un manifiesto Node.js `package.json` (`dependencies` y `devDependencies`).

    Limpia rangos SemVer (`^`, `~`) y genera PURLs `pkg:npm/<paquete>@<version>`.
    """
    file_path = Path(path)
    data = json.loads(file_path.read_text(encoding="utf-8"))
    components: list[Component] = []

    sections = (
        ("dependencies", "required"),
        ("devDependencies", "optional"),
    )

    for section_key, scope in sections:
        deps = data.get(section_key, {})
        if not isinstance(deps, dict):
            continue

        for pkg_name, raw_spec in deps.items():
            if not isinstance(raw_spec, str):
                continue
            clean_version = _clean_npm_version(raw_spec)
            if not clean_version:
                continue

            group = ""
            if pkg_name.startswith("@") and "/" in pkg_name:
                group = pkg_name.split("/", 1)[0]

            purl = build_purl("npm", pkg_name, clean_version)
            components.append(
                Component(
                    name=pkg_name,
                    version=clean_version,
                    ecosystem="npm",
                    purl=purl,
                    source_file=file_path.name,
                    group=group,
                    scope=scope,
                    raw_spec=raw_spec,
                )
            )

    return components


def _extract_xml_tag(block: str, tag: str) -> str:
    """Extrae el valor textual de una etiqueta XML simple dentro de un bloque."""
    match = re.search(rf"<{tag}\b[^>]*>\s*([^<]+?)\s*</{tag}>", block, re.DOTALL)
    return match.group(1).strip() if match else ""


def _resolve_maven_properties(value: str, properties: dict[str, str]) -> str:
    """Resuelve placeholders `${propiedad}` en valores de Maven `pom.xml`."""
    resolved = value
    for _ in range(5):
        if "${" not in resolved:
            break
        updated = _PROP_PLACEHOLDER_RE.sub(
            lambda m: properties.get(m.group(1), m.group(0)),
            resolved,
        )
        if updated == resolved:
            break
        resolved = updated
    return resolved.strip()


def parse_pom_xml(path: Path | str) -> list[Component]:
    """Parsea un archivo Maven `pom.xml` con un parser regex seguro (sin `xml.etree`).

    Maneja espacios de nombres XML, elimina comentarios `<!-- ... -->`, resuelve
    propiedades `${...}` definidas en `<properties>` y genera PURLs
    `pkg:maven/<groupId>/<artifactId>@<version>`.
    """
    file_path = Path(path)
    raw_xml = file_path.read_text(encoding="utf-8")

    # 1. Eliminar comentarios XML para evitar falsos positivos en deps comentadas
    clean_xml = _XML_COMMENT_RE.sub("", raw_xml)

    # 2. Extraer propiedades definidas en <properties>...</properties>
    properties: dict[str, str] = {}
    for prop_block in _PROPERTIES_BLOCK_RE.findall(clean_xml):
        for prop_key, prop_val in _PROPERTY_TAG_RE.findall(prop_block):
            properties[prop_key.strip()] = prop_val.strip()

    # Extraer <version> a nivel raíz del proyecto para soportar ${project.version}
    root_xml = _DEPENDENCIES_BLOCK_RE.sub("", clean_xml)
    root_xml = _BUILD_BLOCK_RE.sub("", root_xml)
    root_xml = _DEP_MGMT_BLOCK_RE.sub("", root_xml)
    root_xml = _PARENT_BLOCK_RE.sub("", root_xml)
    project_version = _extract_xml_tag(root_xml, "version")
    if project_version:
        properties.setdefault("project.version", project_version)

    # 3. Extraer bloques <dependencies> reales (excluyendo <build> y <dependencyManagement>)
    scoped_xml = _BUILD_BLOCK_RE.sub("", clean_xml)
    scoped_xml = _DEP_MGMT_BLOCK_RE.sub("", scoped_xml)

    components: list[Component] = []
    for deps_block in _DEPENDENCIES_BLOCK_RE.findall(scoped_xml):
        for dep_block in _DEPENDENCY_BLOCK_RE.findall(deps_block):
            raw_group = _extract_xml_tag(dep_block, "groupId")
            raw_artifact = _extract_xml_tag(dep_block, "artifactId")
            raw_version = _extract_xml_tag(dep_block, "version")
            raw_scope = _extract_xml_tag(dep_block, "scope").lower()

            group = _resolve_maven_properties(raw_group, properties)
            artifact = _resolve_maven_properties(raw_artifact, properties)
            version = _resolve_maven_properties(raw_version, properties)

            if not group or not artifact or not version or "${" in version:
                continue

            cdx_scope = "optional" if raw_scope in {"test", "provided"} else "required"
            purl = build_purl("maven", artifact, version, group=group)
            components.append(
                Component(
                    name=artifact,
                    version=version,
                    ecosystem="maven",
                    purl=purl,
                    source_file=file_path.name,
                    group=group,
                    scope=cdx_scope,
                    raw_spec=raw_version,
                )
            )

    return components


def discover_and_parse(scan_dir: Path | str) -> tuple[list[Component], list[str]]:
    """Descubre y parsea recursivamente manifiestos soportados en un directorio.

    Soporta `requirements.txt`, `package.json` y `pom.xml`, ignorando carpetas de
    entorno virtual, artefactos compilados y dependencias vendoreadas.
    """
    root = Path(scan_dir).resolve()
    if not root.exists():
        raise FileNotFoundError(f"El directorio a escanear no existe: {root}")

    supported_parsers = {
        "requirements.txt": parse_requirements_txt,
        "package.json": parse_package_json,
        "pom.xml": parse_pom_xml,
    }

    components: list[Component] = []
    scanned_files: list[str] = []

    manifest_paths: list[Path] = []
    for file_path in sorted(root.rglob("*")):
        if not file_path.is_file():
            continue
        if file_path.name not in supported_parsers:
            continue
        rel_parts = file_path.relative_to(root).parts
        if any(part in IGNORED_DIRS for part in rel_parts[:-1]):
            continue
        manifest_paths.append(file_path)

    for manifest in manifest_paths:
        parser = supported_parsers[manifest.name]
        parsed = parser(manifest)
        rel_label = manifest.relative_to(root).as_posix()
        scanned_files.append(rel_label)
        # Actualizar source_file con la ruta relativa limpia dentro del scan_dir
        for comp in parsed:
            components.append(
                Component(
                    name=comp.name,
                    version=comp.version,
                    ecosystem=comp.ecosystem,
                    purl=comp.purl,
                    source_file=rel_label,
                    group=comp.group,
                    scope=comp.scope,
                    raw_spec=comp.raw_spec,
                )
            )

    return components, scanned_files
