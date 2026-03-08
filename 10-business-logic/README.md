← [09 — API and Modern Stack](../09-api-and-modern-stack/README.md) | Section 10 — Business Logic | [11 — Cryptography and Tokens](../11-cryptography-and-tokens/README.md) →

---

# Section 10 — Business Logic

> **OWASP Testing Guide Reference:** WSTG-BUSL (Business Logic Testing)

## Table of Contents

| Topic | File | OWASP WSTG ID | Detection Risk | Impact Risk | Description |
|-------|------|---------------|----------------|-------------|-------------|
| Logic Flaw Methodology | [logic-flaw-methodology.md](./logic-flaw-methodology.md) | WSTG-BUSL-01 | Low | High | Systematic approach to finding business logic flaws |
| Payment Manipulation | [payment-manipulation.md](./payment-manipulation.md) | WSTG-BUSL-06 | Low | Critical | Price tampering, currency rounding, discount stacking |
| Workflow Bypass | [workflow-bypass.md](./workflow-bypass.md) | WSTG-BUSL-07 | Low | High | Multi-step process skipping, state manipulation |
| Rate Limiting Abuse | [rate-limiting-abuse.md](./rate-limiting-abuse.md) | WSTG-BUSL-09 | Medium | Medium | Rate limit bypass, resource exhaustion, IP rotation |
| Mass Assignment | [mass-assignment.md](./mass-assignment.md) | WSTG-BUSL-08 | Low | High | Object property injection, hidden field manipulation |
| Account Takeover Chains | [account-takeover-chains.md](./account-takeover-chains.md) | WSTG-BUSL-01 | Low | Critical | Combining low-severity bugs for full account takeover |
| File & Data Validation | [file-and-data-validation.md](./file-and-data-validation.md) | WSTG-BUSL-08 | Low | Medium | File type/size bypass, data integrity checks |

## Section Overview

Business logic vulnerabilities that cannot be detected by automated scanners, requiring manual analysis of application workflows, payment processing, and multi-step processes.
