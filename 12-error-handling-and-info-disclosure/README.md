← [11 — Cryptography and Tokens](../11-cryptography-and-tokens/README.md) | Section 12 — Error Handling and Info Disclosure | [13 — WAF and Filter Evasion](../13-waf-and-filter-evasion/README.md) →

---

# Section 12 — Error Handling and Info Disclosure

> **OWASP Testing Guide Reference:** WSTG-ERRH (Error Handling) and WSTG-INFO

## Table of Contents

| Topic | File | OWASP WSTG ID | Detection Risk | Impact Risk | Description |
|-------|------|---------------|----------------|-------------|-------------|
| Verbose Errors | [verbose-errors.md](./verbose-errors.md) | WSTG-ERRH-01 | Low | Medium | Stack traces, debug messages, framework error pages |
| Debug Endpoints | [debug-endpoints.md](./debug-endpoints.md) | WSTG-CONF-01 | Low | High | Spring Actuator, Django debug, phpinfo, profiling endpoints |
| Source Code Exposure | [source-code-exposure.md](./source-code-exposure.md) | WSTG-INFO-05 | Low | High | .git, .svn, backup files, DS_Store, source map files |
| Metadata Leaks | [metadata-leaks.md](./metadata-leaks.md) | WSTG-INFO-02 | Low | Low | Server headers, technology disclosure, version exposure |
| API Error Information | [api-error-information.md](./api-error-information.md) | WSTG-ERRH-01 | Low | Medium | Verbose API errors, GraphQL error leakage, stack traces in JSON |

## Section Overview

Information disclosure vulnerabilities from error handling, debug interfaces, and metadata exposure that reveal implementation details useful for further attacks.
