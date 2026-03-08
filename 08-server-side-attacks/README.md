← [07 — Client-Side Attacks](../07-client-side-attacks/README.md) | Section 08 — Server-Side Attacks | [09 — API and Modern Stack](../09-api-and-modern-stack/README.md) →

---

# Section 08 — Server-Side Attacks

> **OWASP Testing Guide Reference:** WSTG-INPV (Input Validation Testing)

## Table of Contents

| Topic | File | OWASP WSTG ID | Detection Risk | Impact Risk | Description |
|-------|------|---------------|----------------|-------------|-------------|
| SSRF | [ssrf.md](./ssrf.md) | WSTG-INPV-19 | Medium | Critical | Server-Side Request Forgery, protocol smuggling, cloud metadata access |
| XXE | [xxe.md](./xxe.md) | WSTG-INPV-07 | Medium | High | XML External Entity injection, blind XXE, OOB data exfiltration |
| Deserialization | [deserialization.md](./deserialization.md) | WSTG-INPV-04 | Medium | Critical | Java, .NET, PHP, Python, Ruby, Node.js deserialization attacks |
| File Upload | [file-upload.md](./file-upload.md) | WSTG-BUSL-08 | Medium | Critical | Unrestricted upload, extension bypass, content-type abuse, web shells |
| File Inclusion | [file-inclusion.md](./file-inclusion.md) | WSTG-INPV-11 | High | Critical | LFI, RFI, PHP wrappers, log poisoning |
| Path Traversal | [path-traversal.md](./path-traversal.md) | WSTG-INPV-03 | Medium | High | Directory traversal, encoding bypass, null byte injection |
| Race Conditions | [race-conditions.md](./race-conditions.md) | WSTG-BUSL-09 | Low | High | TOCTOU, limit-overrun, state-based race conditions |
| HTTP Request Smuggling | [http-request-smuggling.md](./http-request-smuggling.md) | WSTG-INPV-15 | Low | Critical | CL.TE, TE.CL, TE.TE, H2.CL, HTTP/2 desync attacks |

## Section Overview

Server-side vulnerability classes that exploit backend processing flaws, from request forgery and XML parsing to deserialization and HTTP protocol-level attacks.
