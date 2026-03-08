# Testing Checklists

> **OWASP Mapping:** N/A (Methodology)
> **Detection Risk:** N/A
> **Impact Risk:** N/A

---

## Strategic Overview

Checklists prevent testers from forgetting common test cases under time pressure. They are not a substitute for creative manual testing and threat-model-driven exploration, but they ensure baseline coverage across every engagement. These checklists are organized by OWASP Web Security Testing Guide (WSTG) category and reference specific knowledge base articles for detailed technique guidance.

Use the status tracking format throughout the engagement and include the completed checklist as a report appendix to demonstrate coverage.

### Status Tracking Format

| Status | Meaning |
|--------|---------|
| `[ ]` | Not yet tested |
| `[P]` | Tested -- Pass (no finding) |
| `[F]` | Tested -- Fail (finding documented) |
| `[N/A]` | Not applicable to this engagement |

## Technical Deep-Dive

### Information Gathering (WSTG-INFO)

| Status | Test ID | Test Case | KB Reference |
|--------|---------|-----------|-------------|
| `[ ]` | INFO-01 | Search engine discovery and reconnaissance | ../01-reconnaissance/search-engine-discovery.md |
| `[ ]` | INFO-02 | Fingerprint web server (type, version, modules) | ../01-reconnaissance/web-server-fingerprinting.md |
| `[ ]` | INFO-03 | Review webserver metafiles (robots.txt, sitemap.xml, security.txt) | ../01-reconnaissance/metafile-analysis.md |
| `[ ]` | INFO-04 | Enumerate applications on web server (virtual hosts, alternate ports) | ../01-reconnaissance/application-enumeration.md |
| `[ ]` | INFO-05 | Review webpage content for information leakage (comments, metadata) | ../01-reconnaissance/content-review.md |
| `[ ]` | INFO-06 | Identify application entry points (forms, APIs, file uploads) | ../03-mapping-and-analysis/entry-point-identification.md |
| `[ ]` | INFO-07 | Map execution paths through application (workflows, state machines) | ../03-mapping-and-analysis/execution-path-mapping.md |
| `[ ]` | INFO-08 | Fingerprint web application framework and components | ../01-reconnaissance/framework-fingerprinting.md |
| `[ ]` | INFO-09 | Fingerprint web application (custom vs. off-the-shelf) | ../01-reconnaissance/application-fingerprinting.md |
| `[ ]` | INFO-10 | Map application architecture (load balancers, CDN, microservices) | ../03-mapping-and-analysis/architecture-mapping.md |

### Configuration and Deployment Management (WSTG-CONF)

| Status | Test ID | Test Case | KB Reference |
|--------|---------|-----------|-------------|
| `[ ]` | CONF-01 | Test network infrastructure configuration (ports, services, headers) | ../02-configuration/network-infrastructure.md |
| `[ ]` | CONF-02 | Test application platform configuration (default settings, admin panels) | ../02-configuration/platform-configuration.md |
| `[ ]` | CONF-03 | Test file extension handling (executable extensions, MIME types) | ../02-configuration/file-extension-handling.md |
| `[ ]` | CONF-04 | Review old backup and unreferenced files (.bak, .old, .swp, .git) | ../02-configuration/backup-file-discovery.md |
| `[ ]` | CONF-05 | Enumerate infrastructure and application admin interfaces | ../02-configuration/admin-interface-discovery.md |
| `[ ]` | CONF-06 | Test HTTP methods (PUT, DELETE, TRACE, OPTIONS) | ../02-configuration/http-methods.md |
| `[ ]` | CONF-07 | Test HTTP Strict Transport Security (HSTS, security headers) | ../02-configuration/security-headers.md |
| `[ ]` | CONF-08 | Test RIA cross-domain policy (crossdomain.xml, CORS) | ../02-configuration/cross-domain-policy.md |
| `[ ]` | CONF-09 | Test file permission (directory listing, sensitive file access) | ../02-configuration/file-permissions.md |
| `[ ]` | CONF-10 | Test for subdomain takeover | ../02-configuration/subdomain-takeover.md |
| `[ ]` | CONF-11 | Test cloud storage (S3 bucket permissions, Azure blob access) | ../02-configuration/cloud-storage-exposure.md |
| `[ ]` | CONF-12 | Test Content Security Policy and other security headers | ../02-configuration/content-security-policy.md |

### Identity Management (WSTG-IDNT)

| Status | Test ID | Test Case | KB Reference |
|--------|---------|-----------|-------------|
| `[ ]` | IDNT-01 | Test role definitions (user, admin, manager hierarchy) | ../04-authentication/role-definitions.md |
| `[ ]` | IDNT-02 | Test user registration process (validation, duplicates, enumeration) | ../04-authentication/user-registration.md |
| `[ ]` | IDNT-03 | Test account provisioning process | ../04-authentication/account-provisioning.md |
| `[ ]` | IDNT-04 | Test account enumeration and guessable user accounts | ../04-authentication/account-enumeration.md |
| `[ ]` | IDNT-05 | Test weak or unenforced username policy | ../04-authentication/username-policy.md |

### Authentication (WSTG-ATHN)

| Status | Test ID | Test Case | KB Reference |
|--------|---------|-----------|-------------|
| `[ ]` | ATHN-01 | Test for credentials transported over encrypted channel | ../04-authentication/credential-transport.md |
| `[ ]` | ATHN-02 | Test for default credentials (admin/admin, vendor defaults) | ../04-authentication/default-credentials.md |
| `[ ]` | ATHN-03 | Test for weak lock out mechanism (brute force protection) | ../04-authentication/lockout-mechanism.md |
| `[ ]` | ATHN-04 | Test for bypassing authentication schema | ../04-authentication/authentication-bypass.md |
| `[ ]` | ATHN-05 | Test for vulnerable remember password (token storage, cookie flags) | ../04-authentication/remember-password.md |
| `[ ]` | ATHN-06 | Test for browser cache weaknesses (cached credentials, autocomplete) | ../04-authentication/browser-cache.md |
| `[ ]` | ATHN-07 | Test for weak password policy (complexity, length, history) | ../04-authentication/password-policy.md |
| `[ ]` | ATHN-08 | Test for weak security question/answer (password recovery) | ../04-authentication/security-questions.md |
| `[ ]` | ATHN-09 | Test for weak password change/reset (token predictability, flow bypass) | ../04-authentication/password-reset.md |
| `[ ]` | ATHN-10 | Test for weaker authentication in alternative channel (mobile, API) | ../04-authentication/alternative-channel-auth.md |
| `[ ]` | ATHN-11 | Test multi-factor authentication (bypass, downgrade, backup codes) | ../04-authentication/mfa-testing.md |

### Authorization (WSTG-ATHZ)

| Status | Test ID | Test Case | KB Reference |
|--------|---------|-----------|-------------|
| `[ ]` | ATHZ-01 | Test directory traversal and file include (LFI/RFI, path traversal) | ../05-authorization/directory-traversal.md |
| `[ ]` | ATHZ-02 | Test for bypassing authorization schema (forced browsing, parameter manipulation) | ../05-authorization/authorization-bypass.md |
| `[ ]` | ATHZ-03 | Test for privilege escalation (vertical: user to admin) | ../05-authorization/privilege-escalation.md |
| `[ ]` | ATHZ-04 | Test for insecure direct object references (IDOR, predictable IDs) | ../05-authorization/idor-testing.md |
| `[ ]` | ATHZ-05 | Test for OAuth and OpenID Connect vulnerabilities | ../05-authorization/oauth-testing.md |

### Session Management (WSTG-SESS)

| Status | Test ID | Test Case | KB Reference |
|--------|---------|-----------|-------------|
| `[ ]` | SESS-01 | Test session management schema (token generation, entropy, rotation) | ../06-session-management/session-schema.md |
| `[ ]` | SESS-02 | Test for cookie attributes (Secure, HttpOnly, SameSite, Path, Domain) | ../06-session-management/cookie-attributes.md |
| `[ ]` | SESS-03 | Test for session fixation | ../06-session-management/session-fixation.md |
| `[ ]` | SESS-04 | Test for exposed session variables (URL, logs, referrer headers) | ../06-session-management/session-exposure.md |
| `[ ]` | SESS-05 | Test for cross-site request forgery (CSRF token validation, SameSite) | ../06-session-management/csrf-testing.md |
| `[ ]` | SESS-06 | Test for logout functionality (server-side invalidation, token revocation) | ../06-session-management/logout-testing.md |
| `[ ]` | SESS-07 | Test session timeout (idle timeout, absolute timeout) | ../06-session-management/session-timeout.md |
| `[ ]` | SESS-08 | Test for session puzzling (session variable overloading) | ../06-session-management/session-puzzling.md |
| `[ ]` | SESS-09 | Test for session hijacking (predictability, network interception) | ../06-session-management/session-hijacking.md |
| `[ ]` | SESS-10 | Test JSON Web Tokens (alg:none, key confusion, claim tampering) | ../06-session-management/jwt-testing.md |

### Input Validation (WSTG-INPV)

| Status | Test ID | Test Case | KB Reference |
|--------|---------|-----------|-------------|
| `[ ]` | INPV-01 | Test for reflected cross-site scripting (XSS) | ../07-input-validation/reflected-xss.md |
| `[ ]` | INPV-02 | Test for stored cross-site scripting | ../07-input-validation/stored-xss.md |
| `[ ]` | INPV-03 | Test for HTTP verb tampering (method override headers) | ../07-input-validation/http-verb-tampering.md |
| `[ ]` | INPV-04 | Test for HTTP parameter pollution | ../07-input-validation/parameter-pollution.md |
| `[ ]` | INPV-05 | Test for SQL injection (error-based, blind, UNION, time-based) | ../07-input-validation/sql-injection.md |
| `[ ]` | INPV-06 | Test for LDAP injection | ../07-input-validation/ldap-injection.md |
| `[ ]` | INPV-07 | Test for XML injection (XXE, XPath injection) | ../07-input-validation/xml-injection.md |
| `[ ]` | INPV-08 | Test for SSI injection | ../07-input-validation/ssi-injection.md |
| `[ ]` | INPV-09 | Test for XPath injection | ../07-input-validation/xpath-injection.md |
| `[ ]` | INPV-10 | Test for IMAP/SMTP injection | ../07-input-validation/mail-injection.md |
| `[ ]` | INPV-11 | Test for code injection (PHP, Python, Node.js expression evaluation) | ../07-input-validation/code-injection.md |
| `[ ]` | INPV-12 | Test for OS command injection | ../07-input-validation/command-injection.md |
| `[ ]` | INPV-13 | Test for format string injection | ../07-input-validation/format-string.md |
| `[ ]` | INPV-14 | Test for incubated vulnerability (time-delayed payloads) | ../07-input-validation/incubated-vulnerabilities.md |
| `[ ]` | INPV-15 | Test for HTTP splitting/smuggling | ../07-input-validation/http-smuggling.md |
| `[ ]` | INPV-16 | Test for HTTP incoming requests (SSRF) | ../07-input-validation/ssrf-testing.md |
| `[ ]` | INPV-17 | Test for DOM-based cross-site scripting | ../07-input-validation/dom-xss.md |
| `[ ]` | INPV-18 | Test for template injection (SSTI -- Jinja2, Twig, Freemarker) | ../07-input-validation/template-injection.md |
| `[ ]` | INPV-19 | Test for NoSQL injection | ../07-input-validation/nosql-injection.md |

### Error Handling (WSTG-ERRH)

| Status | Test ID | Test Case | KB Reference |
|--------|---------|-----------|-------------|
| `[ ]` | ERRH-01 | Test for improper error handling (stack traces, debug info, verbose errors) | ../08-error-handling/improper-error-handling.md |
| `[ ]` | ERRH-02 | Test for stack traces (framework-specific error pages) | ../08-error-handling/stack-traces.md |

### Cryptography (WSTG-CRYP)

| Status | Test ID | Test Case | KB Reference |
|--------|---------|-----------|-------------|
| `[ ]` | CRYP-01 | Test for weak transport layer security (TLS version, cipher suites) | ../09-cryptography/transport-security.md |
| `[ ]` | CRYP-02 | Test for padding oracle | ../09-cryptography/padding-oracle.md |
| `[ ]` | CRYP-03 | Test for sensitive information sent via unencrypted channels | ../09-cryptography/unencrypted-channels.md |
| `[ ]` | CRYP-04 | Test for weak encryption (algorithms, key lengths, key management) | ../09-cryptography/weak-encryption.md |

### Business Logic (WSTG-BUSL)

| Status | Test ID | Test Case | KB Reference |
|--------|---------|-----------|-------------|
| `[ ]` | BUSL-01 | Test business logic data validation (price manipulation, quantity abuse) | ../10-business-logic/data-validation.md |
| `[ ]` | BUSL-02 | Test ability to forge requests (request replay, tampering) | ../10-business-logic/request-forgery.md |
| `[ ]` | BUSL-03 | Test integrity checks (checksums, HMAC validation) | ../10-business-logic/integrity-checks.md |
| `[ ]` | BUSL-04 | Test for process timing (race conditions, TOCTOU) | ../10-business-logic/race-conditions.md |
| `[ ]` | BUSL-05 | Test number of times a function can be used (rate limits, quotas) | ../10-business-logic/function-limits.md |
| `[ ]` | BUSL-06 | Test circumvention of workflows (step skipping, out-of-order) | ../10-business-logic/workflow-bypass.md |
| `[ ]` | BUSL-07 | Test defenses against application misuse (abuse cases) | ../10-business-logic/application-misuse.md |
| `[ ]` | BUSL-08 | Test upload of unexpected file types (web shells, polyglots) | ../10-business-logic/file-upload.md |
| `[ ]` | BUSL-09 | Test upload of malicious files (malware, oversized, zip bombs) | ../10-business-logic/malicious-upload.md |

### Client-Side (WSTG-CLNT)

| Status | Test ID | Test Case | KB Reference |
|--------|---------|-----------|-------------|
| `[ ]` | CLNT-01 | Test for DOM-based cross-site scripting (sources and sinks analysis) | ../11-client-side/dom-xss.md |
| `[ ]` | CLNT-02 | Test for JavaScript execution (eval, setTimeout with strings) | ../11-client-side/javascript-execution.md |
| `[ ]` | CLNT-03 | Test for HTML injection | ../11-client-side/html-injection.md |
| `[ ]` | CLNT-04 | Test for client-side URL redirect (open redirect) | ../11-client-side/open-redirect.md |
| `[ ]` | CLNT-05 | Test for CSS injection | ../11-client-side/css-injection.md |
| `[ ]` | CLNT-06 | Test for client-side resource manipulation (dangling markup) | ../11-client-side/resource-manipulation.md |
| `[ ]` | CLNT-07 | Test for cross-origin resource sharing (CORS misconfiguration) | ../11-client-side/cors-testing.md |
| `[ ]` | CLNT-08 | Test for cross-site flashing (legacy, SWF) | ../11-client-side/cross-site-flashing.md |
| `[ ]` | CLNT-09 | Test for clickjacking (UI redressing, frame busting bypass) | ../11-client-side/clickjacking.md |
| `[ ]` | CLNT-10 | Test WebSockets (origin validation, injection, authentication) | ../11-client-side/websocket-testing.md |
| `[ ]` | CLNT-11 | Test web messaging (postMessage origin validation) | ../11-client-side/web-messaging.md |
| `[ ]` | CLNT-12 | Test browser storage (localStorage, sessionStorage, IndexedDB) | ../11-client-side/browser-storage.md |
| `[ ]` | CLNT-13 | Test for inclusion of third-party functionality (CDN integrity, SRI) | ../11-client-side/third-party-inclusion.md |

### API-Specific Testing

| Status | Test ID | Test Case | KB Reference |
|--------|---------|-----------|-------------|
| `[ ]` | API-01 | Test API authentication mechanisms (API keys, OAuth, JWT) | ../12-api-testing/api-authentication.md |
| `[ ]` | API-02 | Test API authorization (BOLA, BFLA, object-level, function-level) | ../12-api-testing/api-authorization.md |
| `[ ]` | API-03 | Test for excessive data exposure (over-fetching, verbose responses) | ../12-api-testing/data-exposure.md |
| `[ ]` | API-04 | Test rate limiting and resource consumption | ../12-api-testing/rate-limiting.md |
| `[ ]` | API-05 | Test mass assignment (unexpected parameter binding) | ../12-api-testing/mass-assignment.md |
| `[ ]` | API-06 | Test API versioning (accessing deprecated/unpatched versions) | ../12-api-testing/api-versioning.md |
| `[ ]` | API-07 | Test GraphQL-specific issues (introspection, batching, depth limit) | ../12-api-testing/graphql-testing.md |
| `[ ]` | API-08 | Test REST-specific issues (method override, content type negotiation) | ../12-api-testing/rest-testing.md |
| `[ ]` | API-09 | Test for SSRF via API parameters (URL parameters, webhooks) | ../12-api-testing/api-ssrf.md |
| `[ ]` | API-10 | Test API documentation exposure (Swagger UI, OpenAPI spec, GraphQL introspection) | ../12-api-testing/api-documentation.md |

### Quick-Reference Summary Checklists

The following condensed checklists serve as rapid memory aids during testing. Each item is a one-line reminder; refer to the detailed checklist above for test IDs and KB references.

#### Authentication Quick Check

```
[ ] Default/common credentials tested
[ ] Brute force protection verified (lockout, CAPTCHA, rate limit)
[ ] Password policy enforced (complexity, length, history)
[ ] Password reset flow secure (token entropy, expiration, one-time use)
[ ] MFA implementation tested (bypass, downgrade, backup code abuse)
[ ] Session token rotation on login
[ ] Credential enumeration via login/reset/registration responses
[ ] Authentication bypass via parameter manipulation or forced browsing
[ ] SSO/OAuth/SAML implementation vulnerabilities
```

#### Authorization Quick Check

```
[ ] Horizontal privilege escalation (IDOR across all data-access endpoints)
[ ] Vertical privilege escalation (user to admin functions)
[ ] Forced browsing to restricted pages/endpoints
[ ] Parameter tampering (role, tenant, user ID in requests)
[ ] API endpoint authorization (every endpoint, every method)
[ ] File access controls (download endpoints, path traversal)
[ ] Multi-tenant isolation verified
```

#### Input Validation Quick Check

```
[ ] SQL injection (all parameters: GET, POST, headers, cookies)
[ ] XSS (reflected, stored, DOM-based across all inputs)
[ ] Command injection (parameters passed to system functions)
[ ] SSTI (template engine injection via user-controlled strings)
[ ] SSRF (URL parameters, webhook URLs, file import URLs)
[ ] XXE (XML parsers, DOCX/XLSX upload, SOAP endpoints)
[ ] NoSQL injection (MongoDB operators in JSON inputs)
[ ] HTTP request smuggling (CL.TE, TE.CL, TE.TE variants)
[ ] File upload bypass (extension, MIME type, magic bytes, path traversal)
```

#### Session Management Quick Check

```
[ ] Cookie flags: Secure, HttpOnly, SameSite
[ ] Session ID entropy sufficient (>128 bits)
[ ] Session invalidated on logout (server-side)
[ ] Session timeout implemented (idle + absolute)
[ ] Session fixation tested
[ ] CSRF protection on state-changing operations
[ ] JWT implementation (alg:none, key confusion, claim tampering)
[ ] Concurrent session handling
```

#### Error Handling Quick Check

```
[ ] Custom error pages (no stack traces in production)
[ ] Consistent error responses (no information leakage in differences)
[ ] Debug mode disabled
[ ] Verbose SQL/database errors suppressed
[ ] Framework-specific error pages removed
```

#### Cryptography Quick Check

```
[ ] TLS 1.2+ enforced (no SSLv3, TLS 1.0, TLS 1.1)
[ ] Strong cipher suites only (no RC4, DES, 3DES, NULL)
[ ] Valid certificate chain (not expired, correct hostname, trusted CA)
[ ] HSTS header present with appropriate max-age
[ ] No mixed content (HTTP resources on HTTPS pages)
[ ] Password storage (bcrypt/scrypt/argon2, not MD5/SHA1)
```

#### Business Logic Quick Check

```
[ ] Price/quantity manipulation in purchase flows
[ ] Workflow step skipping (direct access to later steps)
[ ] Race conditions on critical operations (double-spend, duplicate creation)
[ ] Rate limit bypass (header manipulation, distributed requests)
[ ] Coupon/discount abuse (reuse, negative values, stacking)
[ ] Feature abuse (mass data export, automated scraping)
```

## Detection & Mitigation Awareness

Completed checklists provide defenders with visibility into what was tested and, critically, what was not. Include the completed checklist as a report appendix so the client can:

- Verify coverage against their compliance requirements
- Identify areas marked N/A that may warrant future testing
- Use Pass results as evidence for audit purposes
- Prioritize Fail results for remediation

## Cross-References

- [Engagement Workflow](engagement-workflow.md)
- [Reporting Templates](reporting-templates.md)
- [Web Application Threat Modeling](webapp-threat-modeling.md)
- [Scoping and Rules of Engagement](scoping-and-rules-of-engagement.md)

## References

- OWASP Web Security Testing Guide v4.2: https://owasp.org/www-project-web-security-testing-guide/
- OWASP WSTG Checklist: https://github.com/OWASP/wstg/tree/master/checklists
- OWASP API Security Top 10 (2023): https://owasp.org/API-Security/
- OWASP Testing Checklist (Excel): https://github.com/OWASP/wstg/blob/master/checklists/OWASP_Web_Application_Testing_Checklist.xlsx
- WSTG Test Case Reference: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/
