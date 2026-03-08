← [12 — Error Handling and Info Disclosure](../12-error-handling-and-info-disclosure/README.md) | Section 13 — WAF and Filter Evasion | [14 — Post-Exploitation](../14-post-exploitation/README.md) →

---

# Section 13 — WAF and Filter Evasion

> **OWASP Testing Guide Reference:** N/A (cross-cutting concern)

## Table of Contents

| Topic | File | OWASP WSTG ID | Detection Risk | Impact Risk | Description |
|-------|------|---------------|----------------|-------------|-------------|
| WAF Identification | [waf-identification.md](./waf-identification.md) | N/A | Low | Low | WAF fingerprinting, behavior analysis, wafw00f |
| Encoding Bypass | [encoding-bypass.md](./encoding-bypass.md) | N/A | Medium | Medium | Double encoding, Unicode normalization, HTML entities, mixed encoding |
| Payload Mutation | [payload-mutation.md](./payload-mutation.md) | N/A | Medium | Medium | Obfuscation, alternative syntax, polyglot payloads |
| Filter Circumvention | [filter-circumvention.md](./filter-circumvention.md) | N/A | Medium | Medium | Blacklist bypass, content-type manipulation, chunked encoding |
| HTTP/2 Smuggling Bypass | [http2-smuggling-bypass.md](./http2-smuggling-bypass.md) | N/A | Low | High | HTTP/2 specific WAF bypasses, header manipulation |

## Section Overview

Techniques for identifying and bypassing Web Application Firewalls, input filters, and security controls that block exploitation of underlying vulnerabilities.
