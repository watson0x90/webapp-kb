# Web Application Penetration Testing -- OWASP Mapping Index

Complete mapping of every technique in this knowledge base to its OWASP classification, CWE identifier, and file location. Organized by OWASP Top 10 (2021) categories with secondary WSTG cross-reference.

---

## Part 1: OWASP Top 10 (2021) Mapping

### A01:2021 -- Broken Access Control

| OWASP Top 10 | WSTG ID | CWE | Technique Name | KB Article | Detection Risk | Impact Risk |
|---|---|---|---|---|---|---|
| A01:2021 | WSTG-ATHZ-01 | CWE-639 | IDOR | [05-authorization-attacks/idor.md](05-authorization-attacks/idor.md) | Medium | High |
| A01:2021 | WSTG-ATHZ-02 | CWE-285 | Privilege Escalation | [05-authorization-attacks/privilege-escalation.md](05-authorization-attacks/privilege-escalation.md) | Low | Critical |
| A01:2021 | WSTG-ATHZ-03 | CWE-425 | Forced Browsing | [05-authorization-attacks/forced-browsing.md](05-authorization-attacks/forced-browsing.md) | Low | Medium |
| A01:2021 | WSTG-ATHZ-04 | CWE-639 | Horizontal Access Control | [05-authorization-attacks/horizontal-access-control.md](05-authorization-attacks/horizontal-access-control.md) | Low | High |
| A01:2021 | WSTG-BUSL-01 | CWE-840 | Business Logic Flaws | [10-business-logic/logic-flaw-methodology.md](10-business-logic/logic-flaw-methodology.md) | Low | High |
| A01:2021 | WSTG-ATHZ-01 | CWE-862 | RBAC Testing | [05-authorization-attacks/rbac-testing.md](05-authorization-attacks/rbac-testing.md) | Low | High |
| A01:2021 | WSTG-CLNT-09 | CWE-346 | CORS Misconfiguration | [07-client-side-attacks/cors-misconfiguration.md](07-client-side-attacks/cors-misconfiguration.md) | Low | High |

### A02:2021 -- Cryptographic Failures

| OWASP Top 10 | WSTG ID | CWE | Technique Name | KB Article | Detection Risk | Impact Risk |
|---|---|---|---|---|---|---|
| A02:2021 | WSTG-CRYP-01 | CWE-326 | TLS/SSL Analysis | [11-cryptography-and-tokens/tls-ssl-analysis.md](11-cryptography-and-tokens/tls-ssl-analysis.md) | Low | Medium |
| A02:2021 | WSTG-CRYP-03 | CWE-327 | Weak Cryptography | [11-cryptography-and-tokens/weak-cryptography.md](11-cryptography-and-tokens/weak-cryptography.md) | Low | High |
| A02:2021 | WSTG-CRYP-04 | CWE-330 | Token Predictability | [11-cryptography-and-tokens/token-predictability.md](11-cryptography-and-tokens/token-predictability.md) | Low | High |
| A02:2021 | WSTG-SESS-01 | CWE-614 | Cookie Security | [11-cryptography-and-tokens/cookie-security.md](11-cryptography-and-tokens/cookie-security.md) | Low | Medium |
| A02:2021 | WSTG-CRYP-02 | CWE-320 | Key Management | [11-cryptography-and-tokens/key-management.md](11-cryptography-and-tokens/key-management.md) | Low | Critical |

### A03:2021 -- Injection

| OWASP Top 10 | WSTG ID | CWE | Technique Name | KB Article | Detection Risk | Impact Risk |
|---|---|---|---|---|---|---|
| A03:2021 | WSTG-INPV-05 | CWE-89 | SQL Injection | [06-injection-attacks/sql-injection.md](06-injection-attacks/sql-injection.md) | High | Critical |
| A03:2021 | WSTG-INPV-05 | CWE-943 | NoSQL Injection | [06-injection-attacks/nosql-injection.md](06-injection-attacks/nosql-injection.md) | Medium | High |
| A03:2021 | WSTG-INPV-12 | CWE-78 | Command Injection | [06-injection-attacks/command-injection.md](06-injection-attacks/command-injection.md) | High | Critical |
| A03:2021 | WSTG-INPV-06 | CWE-90 | LDAP Injection | [06-injection-attacks/ldap-injection.md](06-injection-attacks/ldap-injection.md) | Medium | High |
| A03:2021 | WSTG-INPV-18 | CWE-1336 | Server-Side Template Injection | [06-injection-attacks/ssti.md](06-injection-attacks/ssti.md) | Medium | Critical |
| A03:2021 | WSTG-INPV-09 | CWE-643 | XPath Injection | [06-injection-attacks/xpath-injection.md](06-injection-attacks/xpath-injection.md) | Medium | High |
| A03:2021 | WSTG-INPV-15 | CWE-113 | Header Injection | [06-injection-attacks/header-injection.md](06-injection-attacks/header-injection.md) | Medium | Medium |
| A03:2021 | WSTG-INPV-11 | CWE-917 | Expression Language Injection | [06-injection-attacks/expression-language-injection.md](06-injection-attacks/expression-language-injection.md) | Medium | Critical |
| A03:2021 | WSTG-INPV-01 | CWE-79 | Reflected XSS | [07-client-side-attacks/xss-reflected.md](07-client-side-attacks/xss-reflected.md) | High | Medium |
| A03:2021 | WSTG-INPV-02 | CWE-79 | Stored XSS | [07-client-side-attacks/xss-stored.md](07-client-side-attacks/xss-stored.md) | Medium | High |
| A03:2021 | WSTG-CLNT-01 | CWE-79 | DOM XSS | [07-client-side-attacks/xss-dom.md](07-client-side-attacks/xss-dom.md) | Low | Medium |

### A04:2021 -- Insecure Design

| OWASP Top 10 | WSTG ID | CWE | Technique Name | KB Article | Detection Risk | Impact Risk |
|---|---|---|---|---|---|---|
| A04:2021 | WSTG-BUSL-01 | CWE-840 | Logic Flaw Methodology | [10-business-logic/logic-flaw-methodology.md](10-business-logic/logic-flaw-methodology.md) | Low | High |
| A04:2021 | WSTG-BUSL-07 | CWE-841 | Workflow Bypass | [10-business-logic/workflow-bypass.md](10-business-logic/workflow-bypass.md) | Low | High |
| A04:2021 | WSTG-BUSL-09 | CWE-799 | Rate Limiting Abuse | [10-business-logic/rate-limiting-abuse.md](10-business-logic/rate-limiting-abuse.md) | Medium | Medium |
| A04:2021 | WSTG-BUSL-06 | CWE-840 | Payment Manipulation | [10-business-logic/payment-manipulation.md](10-business-logic/payment-manipulation.md) | Low | Critical |

### A05:2021 -- Security Misconfiguration

| OWASP Top 10 | WSTG ID | CWE | Technique Name | KB Article | Detection Risk | Impact Risk |
|---|---|---|---|---|---|---|
| A05:2021 | WSTG-CONF-01 | CWE-16 | Debug Endpoints | [12-error-handling-and-info-disclosure/debug-endpoints.md](12-error-handling-and-info-disclosure/debug-endpoints.md) | Low | High |
| A05:2021 | WSTG-ERRH-01 | CWE-209 | Verbose Errors | [12-error-handling-and-info-disclosure/verbose-errors.md](12-error-handling-and-info-disclosure/verbose-errors.md) | Low | Medium |
| A05:2021 | WSTG-INFO-02 | CWE-200 | Metadata Leaks | [12-error-handling-and-info-disclosure/metadata-leaks.md](12-error-handling-and-info-disclosure/metadata-leaks.md) | Low | Low |
| A05:2021 | WSTG-CLNT-04 | CWE-1021 | Clickjacking | [07-client-side-attacks/clickjacking.md](07-client-side-attacks/clickjacking.md) | Low | Medium |
| A05:2021 | WSTG-CLNT-13 | CWE-942 | CSP Bypass | [07-client-side-attacks/csp-bypass.md](07-client-side-attacks/csp-bypass.md) | Low | Medium |

### A06:2021 -- Vulnerable and Outdated Components

| OWASP Top 10 | WSTG ID | CWE | Technique Name | KB Article | Detection Risk | Impact Risk |
|---|---|---|---|---|---|---|
| A06:2021 | WSTG-INFO-08 | CWE-1104 | Technology Fingerprinting | [02-reconnaissance/technology-fingerprinting.md](02-reconnaissance/technology-fingerprinting.md) | Low | Low |

### A07:2021 -- Identification and Authentication Failures

| OWASP Top 10 | WSTG ID | CWE | Technique Name | KB Article | Detection Risk | Impact Risk |
|---|---|---|---|---|---|---|
| A07:2021 | WSTG-ATHN-03 | CWE-307 | Brute Force & Credential Stuffing | [04-authentication-attacks/brute-force-and-credential-stuffing.md](04-authentication-attacks/brute-force-and-credential-stuffing.md) | High | Medium |
| A07:2021 | WSTG-ATHN-09 | CWE-640 | Password Reset Flaws | [04-authentication-attacks/password-reset-flaws.md](04-authentication-attacks/password-reset-flaws.md) | Low | High |
| A07:2021 | WSTG-ATHN-11 | CWE-304 | MFA Bypass | [04-authentication-attacks/mfa-bypass.md](04-authentication-attacks/mfa-bypass.md) | Medium | Critical |
| A07:2021 | WSTG-ATHN-01 | CWE-287 | OAuth/OIDC Attacks | [04-authentication-attacks/oauth-oidc-attacks.md](04-authentication-attacks/oauth-oidc-attacks.md) | Low | Critical |
| A07:2021 | WSTG-ATHN-01 | CWE-345 | JWT Attacks | [04-authentication-attacks/jwt-attacks.md](04-authentication-attacks/jwt-attacks.md) | Low | Critical |
| A07:2021 | WSTG-ATHN-01 | CWE-287 | SAML Attacks | [04-authentication-attacks/saml-attacks.md](04-authentication-attacks/saml-attacks.md) | Low | Critical |
| A07:2021 | WSTG-SESS-01 | CWE-384 | Session Management | [04-authentication-attacks/session-management.md](04-authentication-attacks/session-management.md) | Low | High |
| A07:2021 | WSTG-ATHN-01 | CWE-287 | SSO Attacks | [04-authentication-attacks/sso-attacks.md](04-authentication-attacks/sso-attacks.md) | Low | Critical |

### A08:2021 -- Software and Data Integrity Failures

| OWASP Top 10 | WSTG ID | CWE | Technique Name | KB Article | Detection Risk | Impact Risk |
|---|---|---|---|---|---|---|
| A08:2021 | WSTG-INPV-04 | CWE-502 | Deserialization | [08-server-side-attacks/deserialization.md](08-server-side-attacks/deserialization.md) | Medium | Critical |
| A08:2021 | WSTG-CLNT-05 | CWE-352 | CSRF | [07-client-side-attacks/csrf.md](07-client-side-attacks/csrf.md) | Low | High |
| A08:2021 | WSTG-BUSL-08 | CWE-915 | Mass Assignment | [10-business-logic/mass-assignment.md](10-business-logic/mass-assignment.md) | Low | High |

### A09:2021 -- Security Logging and Monitoring Failures

Coverage for this category is distributed across the Detection & Mitigation sections of individual technique files throughout the knowledge base. Each KB article includes logging indicators, detection signatures, and monitoring recommendations specific to its attack technique.

Relevant cross-references:

- Verbose error analysis for log content: [12-error-handling-and-info-disclosure/verbose-errors.md](12-error-handling-and-info-disclosure/verbose-errors.md)
- Debug endpoint exposure of logs: [12-error-handling-and-info-disclosure/debug-endpoints.md](12-error-handling-and-info-disclosure/debug-endpoints.md)
- Metadata and information leakage: [12-error-handling-and-info-disclosure/metadata-leaks.md](12-error-handling-and-info-disclosure/metadata-leaks.md)

### A10:2021 -- Server-Side Request Forgery

| OWASP Top 10 | WSTG ID | CWE | Technique Name | KB Article | Detection Risk | Impact Risk |
|---|---|---|---|---|---|---|
| A10:2021 | WSTG-INPV-19 | CWE-918 | SSRF | [08-server-side-attacks/ssrf.md](08-server-side-attacks/ssrf.md) | Medium | Critical |
| A10:2021 | WSTG-INPV-07 | CWE-611 | XXE | [08-server-side-attacks/xxe.md](08-server-side-attacks/xxe.md) | Medium | High |
| A10:2021 | N/A | CWE-918 | Cloud Metadata Exploitation | [14-post-exploitation/cloud-metadata-exploitation.md](14-post-exploitation/cloud-metadata-exploitation.md) | Low | Critical |

---

## Part 2: WSTG Category Cross-Reference

### WSTG-INFO: Information Gathering

| WSTG ID | Technique | KB Article |
|---|---|---|
| WSTG-INFO-02 | Metadata Leaks | [12-error-handling-and-info-disclosure/metadata-leaks.md](12-error-handling-and-info-disclosure/metadata-leaks.md) |
| WSTG-INFO-08 | Technology Fingerprinting | [02-reconnaissance/technology-fingerprinting.md](02-reconnaissance/technology-fingerprinting.md) |

### WSTG-CONF: Configuration and Deployment Management

| WSTG ID | Technique | KB Article |
|---|---|---|
| WSTG-CONF-01 | Debug Endpoints | [12-error-handling-and-info-disclosure/debug-endpoints.md](12-error-handling-and-info-disclosure/debug-endpoints.md) |

### WSTG-IDNT: Identity Management

| WSTG ID | Technique | KB Article |
|---|---|---|
| WSTG-IDNT-01 | RBAC Testing | [05-authorization-attacks/rbac-testing.md](05-authorization-attacks/rbac-testing.md) |

### WSTG-ATHN: Authentication

| WSTG ID | Technique | KB Article |
|---|---|---|
| WSTG-ATHN-01 | OAuth/OIDC Attacks | [04-authentication-attacks/oauth-oidc-attacks.md](04-authentication-attacks/oauth-oidc-attacks.md) |
| WSTG-ATHN-01 | JWT Attacks | [04-authentication-attacks/jwt-attacks.md](04-authentication-attacks/jwt-attacks.md) |
| WSTG-ATHN-01 | SAML Attacks | [04-authentication-attacks/saml-attacks.md](04-authentication-attacks/saml-attacks.md) |
| WSTG-ATHN-01 | SSO Attacks | [04-authentication-attacks/sso-attacks.md](04-authentication-attacks/sso-attacks.md) |
| WSTG-ATHN-03 | Brute Force & Credential Stuffing | [04-authentication-attacks/brute-force-and-credential-stuffing.md](04-authentication-attacks/brute-force-and-credential-stuffing.md) |
| WSTG-ATHN-09 | Password Reset Flaws | [04-authentication-attacks/password-reset-flaws.md](04-authentication-attacks/password-reset-flaws.md) |
| WSTG-ATHN-11 | MFA Bypass | [04-authentication-attacks/mfa-bypass.md](04-authentication-attacks/mfa-bypass.md) |

### WSTG-ATHZ: Authorization

| WSTG ID | Technique | KB Article |
|---|---|---|
| WSTG-ATHZ-01 | IDOR | [05-authorization-attacks/idor.md](05-authorization-attacks/idor.md) |
| WSTG-ATHZ-01 | RBAC Testing | [05-authorization-attacks/rbac-testing.md](05-authorization-attacks/rbac-testing.md) |
| WSTG-ATHZ-02 | Privilege Escalation | [05-authorization-attacks/privilege-escalation.md](05-authorization-attacks/privilege-escalation.md) |
| WSTG-ATHZ-03 | Forced Browsing | [05-authorization-attacks/forced-browsing.md](05-authorization-attacks/forced-browsing.md) |
| WSTG-ATHZ-04 | Horizontal Access Control | [05-authorization-attacks/horizontal-access-control.md](05-authorization-attacks/horizontal-access-control.md) |

### WSTG-SESS: Session Management

| WSTG ID | Technique | KB Article |
|---|---|---|
| WSTG-SESS-01 | Session Management | [04-authentication-attacks/session-management.md](04-authentication-attacks/session-management.md) |
| WSTG-SESS-01 | Cookie Security | [11-cryptography-and-tokens/cookie-security.md](11-cryptography-and-tokens/cookie-security.md) |

### WSTG-INPV: Input Validation

| WSTG ID | Technique | KB Article |
|---|---|---|
| WSTG-INPV-01 | Reflected XSS | [07-client-side-attacks/xss-reflected.md](07-client-side-attacks/xss-reflected.md) |
| WSTG-INPV-02 | Stored XSS | [07-client-side-attacks/xss-stored.md](07-client-side-attacks/xss-stored.md) |
| WSTG-INPV-04 | Deserialization | [08-server-side-attacks/deserialization.md](08-server-side-attacks/deserialization.md) |
| WSTG-INPV-05 | SQL Injection | [06-injection-attacks/sql-injection.md](06-injection-attacks/sql-injection.md) |
| WSTG-INPV-05 | NoSQL Injection | [06-injection-attacks/nosql-injection.md](06-injection-attacks/nosql-injection.md) |
| WSTG-INPV-06 | LDAP Injection | [06-injection-attacks/ldap-injection.md](06-injection-attacks/ldap-injection.md) |
| WSTG-INPV-07 | XXE | [08-server-side-attacks/xxe.md](08-server-side-attacks/xxe.md) |
| WSTG-INPV-09 | XPath Injection | [06-injection-attacks/xpath-injection.md](06-injection-attacks/xpath-injection.md) |
| WSTG-INPV-11 | Expression Language Injection | [06-injection-attacks/expression-language-injection.md](06-injection-attacks/expression-language-injection.md) |
| WSTG-INPV-12 | Command Injection | [06-injection-attacks/command-injection.md](06-injection-attacks/command-injection.md) |
| WSTG-INPV-15 | Header Injection | [06-injection-attacks/header-injection.md](06-injection-attacks/header-injection.md) |
| WSTG-INPV-18 | Server-Side Template Injection | [06-injection-attacks/ssti.md](06-injection-attacks/ssti.md) |
| WSTG-INPV-19 | SSRF | [08-server-side-attacks/ssrf.md](08-server-side-attacks/ssrf.md) |

### WSTG-ERRH: Error Handling

| WSTG ID | Technique | KB Article |
|---|---|---|
| WSTG-ERRH-01 | Verbose Errors | [12-error-handling-and-info-disclosure/verbose-errors.md](12-error-handling-and-info-disclosure/verbose-errors.md) |

### WSTG-CRYP: Cryptography

| WSTG ID | Technique | KB Article |
|---|---|---|
| WSTG-CRYP-01 | TLS/SSL Analysis | [11-cryptography-and-tokens/tls-ssl-analysis.md](11-cryptography-and-tokens/tls-ssl-analysis.md) |
| WSTG-CRYP-02 | Key Management | [11-cryptography-and-tokens/key-management.md](11-cryptography-and-tokens/key-management.md) |
| WSTG-CRYP-03 | Weak Cryptography | [11-cryptography-and-tokens/weak-cryptography.md](11-cryptography-and-tokens/weak-cryptography.md) |
| WSTG-CRYP-04 | Token Predictability | [11-cryptography-and-tokens/token-predictability.md](11-cryptography-and-tokens/token-predictability.md) |

### WSTG-BUSL: Business Logic

| WSTG ID | Technique | KB Article |
|---|---|---|
| WSTG-BUSL-01 | Logic Flaw Methodology | [10-business-logic/logic-flaw-methodology.md](10-business-logic/logic-flaw-methodology.md) |
| WSTG-BUSL-06 | Payment Manipulation | [10-business-logic/payment-manipulation.md](10-business-logic/payment-manipulation.md) |
| WSTG-BUSL-07 | Workflow Bypass | [10-business-logic/workflow-bypass.md](10-business-logic/workflow-bypass.md) |
| WSTG-BUSL-08 | Mass Assignment | [10-business-logic/mass-assignment.md](10-business-logic/mass-assignment.md) |
| WSTG-BUSL-09 | Rate Limiting Abuse | [10-business-logic/rate-limiting-abuse.md](10-business-logic/rate-limiting-abuse.md) |

### WSTG-CLNT: Client-Side

| WSTG ID | Technique | KB Article |
|---|---|---|
| WSTG-CLNT-01 | DOM XSS | [07-client-side-attacks/xss-dom.md](07-client-side-attacks/xss-dom.md) |
| WSTG-CLNT-04 | Clickjacking | [07-client-side-attacks/clickjacking.md](07-client-side-attacks/clickjacking.md) |
| WSTG-CLNT-05 | CSRF | [07-client-side-attacks/csrf.md](07-client-side-attacks/csrf.md) |
| WSTG-CLNT-09 | CORS Misconfiguration | [07-client-side-attacks/cors-misconfiguration.md](07-client-side-attacks/cors-misconfiguration.md) |
| WSTG-CLNT-13 | CSP Bypass | [07-client-side-attacks/csp-bypass.md](07-client-side-attacks/csp-bypass.md) |

---

## Risk Legend

### Detection Risk

| Rating | Description |
|---|---|
| Low | Unlikely to trigger WAF/IDS alerts |
| Medium | May trigger generic alerts |
| High | Likely blocked by modern WAFs |
| Critical | Will trigger immediate alerts |

### Impact Risk

| Rating | Description |
|---|---|
| Low | No service disruption possible |
| Medium | Minor disruption (account lockout, cache poisoning) |
| High | Significant disruption (data modification, unauthorized access) |
| Critical | Service outage or data loss likely |

---

Classifications based on OWASP Top 10 (2021), OWASP Web Security Testing Guide (WSTG) v4.2, and MITRE CWE.
