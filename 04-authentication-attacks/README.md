← [Previous Section](../03-mapping-and-analysis/README.md) | Section 04 — Authentication Attacks | [Next Section](../05-authorization-attacks/README.md) →

---

# Section 04 — Authentication Attacks

> **OWASP Testing Guide Reference:** WSTG-ATHN (Authentication Testing)

## Table of Contents

| Topic | File | OWASP WSTG ID | Detection Risk | Impact Risk | Description |
|-------|------|---------------|----------------|-------------|-------------|
| Brute Force & Credential Stuffing | [brute-force-and-credential-stuffing.md](./brute-force-and-credential-stuffing.md) | WSTG-ATHN-03 | High | Medium | Password attacks, rate limit bypass, account lockout testing |
| Password Reset Flaws | [password-reset-flaws.md](./password-reset-flaws.md) | WSTG-ATHN-09 | Low | High | Token predictability, account takeover via reset flows |
| MFA Bypass | [mfa-bypass.md](./mfa-bypass.md) | WSTG-ATHN-11 | Medium | Critical | 2FA bypass techniques, backup code abuse, race conditions |
| OAuth/OIDC Attacks | [oauth-oidc-attacks.md](./oauth-oidc-attacks.md) | WSTG-ATHN-01 | Low | Critical | Authorization code theft, PKCE bypass, token leakage, redirect manipulation |
| JWT Attacks | [jwt-attacks.md](./jwt-attacks.md) | WSTG-ATHN-01 | Low | Critical | None algorithm, key confusion, JWK injection, claim tampering |
| SAML Attacks | [saml-attacks.md](./saml-attacks.md) | WSTG-ATHN-01 | Low | Critical | XML signature wrapping, assertion replay, comment injection |
| Session Management | [session-management.md](./session-management.md) | WSTG-SESS-01 | Low | High | Session fixation, cookie analysis, concurrent session handling |
| SSO Attacks | [sso-attacks.md](./sso-attacks.md) | WSTG-ATHN-01 | Low | Critical | SSO bypass, token reuse across tenants, federated identity flaws |

## Section Overview

Attacks against authentication mechanisms including modern protocols (OAuth 2.0, OIDC, SAML, JWT) and traditional session-based authentication, covering the full spectrum from brute force to protocol-level exploits.
