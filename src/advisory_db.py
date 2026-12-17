"""Catálogo offline documentado de vulnerabilidades CVE históricas (PyPI, npm, Maven).

Diseñado para ejecución 100% reproducible sin conexión a Internet, basado en
registros públicos de NVD (National Vulnerability Database), CWE y avisos de
seguridad oficiales (GHSA / Apache / Spring / PyPA / npm).

Nota: En entornos productivos este catálogo debe complementarse con feeds en vivo
(OSV.dev, NVD API v2, Trivy DB o Grype DB).
"""

from __future__ import annotations

from src.models import Advisory

ADVISORIES: tuple[Advisory, ...] = (
    # =========================================================================
    # MAVEN (Java)
    # =========================================================================
    Advisory(
        cve_id="CVE-2021-44228",
        ecosystem="maven",
        group="org.apache.logging.log4j",
        package="log4j-core",
        min_affected="2.0.0",
        fixed_version="2.17.1",
        cvss_score=10.0,
        severity="CRITICAL",
        cwe_id="CWE-917",
        title="Log4Shell — Ejecución remota de código vía JNDI Lookup",
        description=(
            "Apache Log4j2 evalúa expresiones JNDI no confiables dentro de mensajes "
            "de registro, permitiendo carga remota de clases y RCE sin autenticación."
        ),
        remediation=(
            "Actualizar org.apache.logging.log4j:log4j-core a >= 2.17.1 en pom.xml "
            "y verificar dependencias transitivas con `mvn dependency:tree`."
        ),
    ),
    Advisory(
        cve_id="CVE-2022-22965",
        ecosystem="maven",
        group="org.springframework",
        package="spring-webmvc",
        min_affected="5.3.0",
        fixed_version="5.3.18",
        cvss_score=9.8,
        severity="CRITICAL",
        cwe_id="CWE-94",
        title="Spring4Shell — RCE mediante manipulación de ClassLoader en Data Binding",
        description=(
            "Spring MVC en JDK 9+ permite acceder a propiedades del ClassLoader "
            "mediante parámetros HTTP enlazados a objetos Java, logrando RCE."
        ),
        remediation=(
            "Actualizar org.springframework:spring-webmvc a >= 5.3.18 (o rama 6.x) "
            "en pom.xml y recompilar el artefacto."
        ),
    ),
    Advisory(
        cve_id="CVE-2022-42889",
        ecosystem="maven",
        group="org.apache.commons",
        package="commons-text",
        min_affected="1.5.0",
        fixed_version="1.10.0",
        cvss_score=9.8,
        severity="CRITICAL",
        cwe_id="CWE-94",
        title="Text4Shell — Ejecución arbitraria de código en StringSubstitutor",
        description=(
            "Los interpoladores por defecto (`script`, `dns`, `url`) de Apache Commons "
            "Text permiten ejecución arbitraria de código si procesan entradas no confiables."
        ),
        remediation="Actualizar org.apache.commons:commons-text a >= 1.10.0 en pom.xml.",
    ),
    Advisory(
        cve_id="CVE-2024-1597",
        ecosystem="maven",
        group="org.postgresql",
        package="postgresql",
        min_affected="42.0.0",
        fixed_version="42.7.2",
        cvss_score=9.8,
        severity="CRITICAL",
        cwe_id="CWE-89",
        title="PostgreSQL JDBC — Inyección SQL en PreferQueryMode=SIMPLE",
        description=(
            "El driver pgjdbc puede permitir SQL Injection cuando se emplean parámetros "
            "numéricos negativos seguidos de un literal con signo menos en modo SIMPLE."
        ),
        remediation="Actualizar org.postgresql:postgresql a >= 42.7.2 en pom.xml.",
    ),
    Advisory(
        cve_id="CVE-2022-42003",
        ecosystem="maven",
        group="com.fasterxml.jackson.core",
        package="jackson-databind",
        min_affected="2.0.0",
        fixed_version="2.13.4.2",
        cvss_score=7.5,
        severity="HIGH",
        cwe_id="CWE-502",
        title="Jackson Databind — Denegación de servicio por deserialización anidada",
        description=(
            "Con UNWRAP_SINGLE_VALUE_ARRAYS habilitado, payloads JSON profundamente "
            "anidados agotan la memoria de la JVM causando DoS."
        ),
        remediation=(
            "Actualizar com.fasterxml.jackson.core:jackson-databind a >= 2.13.4.2 "
            "(recomendado 2.17+)."
        ),
    ),
    # =========================================================================
    # PYPI (Python)
    # =========================================================================
    Advisory(
        cve_id="CVE-2020-14343",
        ecosystem="pypi",
        package="pyyaml",
        min_affected="0.0.0",
        fixed_version="5.4",
        cvss_score=9.8,
        severity="CRITICAL",
        cwe_id="CWE-20",
        title="PyYAML — Ejecución arbitraria de código vía yaml.FullLoader",
        description=(
            "El cargador FullLoader en PyYAML < 5.4 permite instanciar objetos Python "
            "arbitrarios al procesar archivos YAML no confiables."
        ),
        remediation="Ejecutar `pip install 'PyYAML>=5.4'` y usar siempre `yaml.safe_load()`.",
    ),
    Advisory(
        cve_id="CVE-2023-50447",
        ecosystem="pypi",
        package="pillow",
        min_affected="0.0.0",
        fixed_version="10.2.0",
        cvss_score=8.1,
        severity="HIGH",
        cwe_id="CWE-94",
        title="Pillow — Ejecución arbitraria de código en PIL.ImageMath.eval",
        description=(
            "El parámetro environment de `PIL.ImageMath.eval()` permite inyección y "
            "ejecución de código Python arbitrario si recibe claves controladas."
        ),
        remediation="Ejecutar `pip install 'Pillow>=10.2.0'` y evitar expresiones dinámicas.",
    ),
    Advisory(
        cve_id="CVE-2023-43804",
        ecosystem="pypi",
        package="urllib3",
        min_affected="0.0.0",
        fixed_version="1.26.17",
        cvss_score=8.1,
        severity="HIGH",
        cwe_id="CWE-200",
        title="urllib3 — Fuga de cabecera Cookie en redirecciones cross-origin",
        description=(
            "urllib3 no elimina la cabecera `Cookie` al seguir redirecciones HTTP hacia "
            "un origen diferente, exponiendo tokens de sesión."
        ),
        remediation="Ejecutar `pip install 'urllib3>=1.26.17'` (o rama `>=2.0.7`).",
    ),
    Advisory(
        cve_id="CVE-2024-26130",
        ecosystem="pypi",
        package="cryptography",
        min_affected="38.0.0",
        fixed_version="42.0.4",
        cvss_score=7.5,
        severity="HIGH",
        cwe_id="CWE-476",
        title="cryptography — Desreferencia NULL (DoS) en serialización PKCS#12",
        description=(
            "Invocar `serialize_key_and_certificates` con certificados y claves no "
            "coincidentes provoca una caída del intérprete Python (segfault / DoS)."
        ),
        remediation="Ejecutar `pip install 'cryptography>=42.0.4'`.",
    ),
    Advisory(
        cve_id="CVE-2024-22195",
        ecosystem="pypi",
        package="jinja2",
        min_affected="0.0.0",
        fixed_version="3.1.3",
        cvss_score=6.1,
        severity="MEDIUM",
        cwe_id="CWE-79",
        title="Jinja2 — Cross-Site Scripting (XSS) mediante filtro xmlattr",
        description=(
            "El filtro `xmlattr` acepta nombres de atributos con espacios, permitiendo "
            "inyectar manejadores de eventos HTML maliciosos (XSS)."
        ),
        remediation="Ejecutar `pip install 'Jinja2>=3.1.3'` y activar autoescaping.",
    ),
    Advisory(
        cve_id="CVE-2023-32681",
        ecosystem="pypi",
        package="requests",
        min_affected="2.3.0",
        fixed_version="2.31.0",
        cvss_score=6.1,
        severity="MEDIUM",
        cwe_id="CWE-200",
        title="requests — Exposición de cabecera Proxy-Authorization en redirecciones",
        description=(
            "Al redirigir solicitudes hacia hosts de destino diferentes, requests puede "
            "filtrar credenciales de proxy en la cabecera `Proxy-Authorization`."
        ),
        remediation="Ejecutar `pip install 'requests>=2.31.0'`.",
    ),
    Advisory(
        cve_id="CVE-2023-5752",
        ecosystem="pypi",
        package="pip",
        min_affected="0.0.0",
        fixed_version="23.3",
        cvss_score=3.3,
        severity="LOW",
        cwe_id="CWE-77",
        title="pip — Inyección de opciones VCS al instalar desde repositorios Mercurial",
        description=(
            "Un especificador VCS Mercurial manipulado puede pasar argumentos extra al "
            "comando `hg`, alterando configuraciones locales."
        ),
        remediation="Ejecutar `python -m pip install --upgrade 'pip>=23.3'`.",
    ),
    # =========================================================================
    # NPM (Node.js)
    # =========================================================================
    Advisory(
        cve_id="CVE-2022-23529",
        ecosystem="npm",
        package="jsonwebtoken",
        min_affected="0.0.0",
        fixed_version="9.0.0",
        cvss_score=7.6,
        severity="HIGH",
        cwe_id="CWE-20",
        title="jsonwebtoken — Ejecución remota de código vía secretOrPublicKey inseguro",
        description=(
            "Un objeto malicioso pasado como `secretOrPublicKey` en `jwt.verify()` "
            "puede sobrescribir el método `toString()` y derivar en RCE."
        ),
        remediation="Ejecutar `npm install jsonwebtoken@^9.0.0` y validar claves estrictamente.",
    ),
    Advisory(
        cve_id="CVE-2020-8203",
        ecosystem="npm",
        package="lodash",
        min_affected="0.0.0",
        fixed_version="4.17.19",
        cvss_score=7.4,
        severity="HIGH",
        cwe_id="CWE-1321",
        title="lodash — Prototype Pollution en _.zipObjectDeep",
        description=(
            "Un atacante puede contaminar `Object.prototype` enviando rutas con "
            "`__proto__` o `constructor.prototype` a `_.zipObjectDeep()`."
        ),
        remediation="Ejecutar `npm install lodash@^4.17.21`.",
    ),
    Advisory(
        cve_id="CVE-2021-23337",
        ecosystem="npm",
        package="lodash",
        min_affected="0.0.0",
        fixed_version="4.17.21",
        cvss_score=7.2,
        severity="HIGH",
        cwe_id="CWE-94",
        title="lodash — Inyección de comandos en la función _.template",
        description=(
            "El parámetro `variable` de `_.template()` no se sanitiza adecuadamente, "
            "permitiendo inyección y ejecución de código JavaScript arbitrario."
        ),
        remediation="Ejecutar `npm install lodash@^4.17.21`.",
    ),
    Advisory(
        cve_id="CVE-2023-45857",
        ecosystem="npm",
        package="axios",
        min_affected="0.8.1",
        fixed_version="1.6.0",
        cvss_score=6.5,
        severity="MEDIUM",
        cwe_id="CWE-352",
        title="axios — Exposición de cookie XSRF-TOKEN a servidores de terceros",
        description=(
            "Axios adjunta la cabecera `X-XSRF-TOKEN` en solicitudes hacia hosts "
            "externos cuando `withCredentials` o cookies del navegador están activos."
        ),
        remediation="Ejecutar `npm install axios@^1.6.0` (recomendado `>=1.7.x`).",
    ),
    Advisory(
        cve_id="CVE-2024-29041",
        ecosystem="npm",
        package="express",
        min_affected="0.0.0",
        fixed_version="4.19.2",
        cvss_score=6.1,
        severity="MEDIUM",
        cwe_id="CWE-601",
        title="Express — Open Redirect mediante URL malformada en res.redirect()",
        description=(
            "Entradas no confiables pasadas a `res.location()` o `res.redirect()` con "
            "esquemas malformados pueden redirigir usuarios a dominios de phishing."
        ),
        remediation="Ejecutar `npm install express@^4.19.2` y validar URLs contra lista blanca.",
    ),
)
