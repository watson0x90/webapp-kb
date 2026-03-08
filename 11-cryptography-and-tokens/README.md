← [10 — Business Logic](../10-business-logic/README.md) | Section 11 — Cryptography and Tokens | [12 — Error Handling and Info Disclosure](../12-error-handling-and-info-disclosure/README.md) →

---

# Section 11 — Cryptography and Tokens

> **OWASP Testing Guide Reference:** WSTG-CRYP (Cryptography Testing)

## Table of Contents

| Topic | File | OWASP WSTG ID | Detection Risk | Impact Risk | Description |
|-------|------|---------------|----------------|-------------|-------------|
| TLS/SSL Analysis | [tls-ssl-analysis.md](./tls-ssl-analysis.md) | WSTG-CRYP-01 | Low | Medium | Protocol versions, cipher suites, certificate validation testing |
| Weak Cryptography | [weak-cryptography.md](./weak-cryptography.md) | WSTG-CRYP-03 | Low | High | ECB mode, weak hashing, predictable IVs, hardcoded keys |
| Token Predictability | [token-predictability.md](./token-predictability.md) | WSTG-CRYP-04 | Low | High | Session token entropy, CSRF token analysis, Sequencer usage |
| Cookie Security | [cookie-security.md](./cookie-security.md) | WSTG-SESS-01 | Low | Medium | Secure/HttpOnly/SameSite flags, cookie scope, encryption |
| Key Management | [key-management.md](./key-management.md) | WSTG-CRYP-02 | Low | Critical | Exposed keys, key rotation testing, key derivation |

## Section Overview

Cryptographic implementation testing covering transport security, token generation, cookie protection, and key management practices.
