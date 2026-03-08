← [Previous Section](../02-reconnaissance/README.md) | Section 03 — Mapping and Analysis | [Next Section](../04-authentication-attacks/README.md) →

---

# Section 03 — Mapping and Analysis

> **OWASP Testing Guide Reference:** WSTG-INFO (Information Gathering)

## Table of Contents

| Topic | File | OWASP WSTG ID | Detection Risk | Impact Risk | Description |
|-------|------|---------------|----------------|-------------|-------------|
| Application Mapping | [application-mapping.md](./application-mapping.md) | WSTG-INFO-06 | Low | Low | Spidering, sitemap analysis, functional flow mapping |
| Attack Surface Identification | [attack-surface-identification.md](./attack-surface-identification.md) | WSTG-INFO-07 | Low | Low | Entry points, trust boundaries, data flow analysis |
| API Schema Discovery | [api-schema-discovery.md](./api-schema-discovery.md) | WSTG-INFO-10 | Low | Low | OpenAPI/Swagger, GraphQL introspection, WSDL, endpoint enumeration |
| Parameter Analysis | [parameter-analysis.md](./parameter-analysis.md) | WSTG-INFO-09 | Medium | Low | Hidden parameters, parameter mining, Param Miner workflows |

## Section Overview

Systematic analysis of the target application's structure, identifying all entry points, API schemas, and hidden parameters to build a complete attack surface map.
