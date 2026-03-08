← [Previous Section](../04-authentication-attacks/README.md) | Section 05 — Authorization Attacks | [Next Section](../06-injection-attacks/README.md) →

---

# Section 05 — Authorization Attacks

> **OWASP Testing Guide Reference:** WSTG-ATHZ (Authorization Testing)

## Table of Contents

| Topic | File | OWASP WSTG ID | Detection Risk | Impact Risk | Description |
|-------|------|---------------|----------------|-------------|-------------|
| IDOR | [idor.md](./idor.md) | WSTG-ATHZ-01 | Medium | High | Insecure Direct Object References, enumeration, UUID prediction |
| Privilege Escalation | [privilege-escalation.md](./privilege-escalation.md) | WSTG-ATHZ-02 | Low | Critical | Vertical privesc, role manipulation, admin function access |
| Forced Browsing | [forced-browsing.md](./forced-browsing.md) | WSTG-ATHZ-03 | Low | Medium | Unlinked resource access, path prediction, backup file discovery |
| Horizontal Access Control | [horizontal-access-control.md](./horizontal-access-control.md) | WSTG-ATHZ-04 | Low | High | Cross-user data access, tenant isolation testing |
| RBAC Testing | [rbac-testing.md](./rbac-testing.md) | WSTG-ATHZ-01 | Low | High | Role-based access methodology, Autorize extension workflows |

## Section Overview

Testing authorization controls to identify access control failures including IDOR, privilege escalation, and multi-tenant isolation issues that allow unauthorized data access.
