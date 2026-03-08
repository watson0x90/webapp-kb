# Reporting Templates

> **OWASP Mapping:** N/A (Methodology)
> **Detection Risk:** N/A
> **Impact Risk:** N/A

---

## Strategic Overview

The penetration test report is the primary deliverable and the lasting artifact of an engagement. A well-structured report communicates risk to executives, provides actionable remediation guidance to developers, and serves as evidence for compliance audits. Poor reporting undermines even the most thorough technical testing -- if a finding cannot be understood and reproduced from the report alone, it has limited value.

This document defines the report structure, finding format, severity rating methodology, and provides sample findings at each severity level. Consistency across reports builds client confidence and enables trend analysis across engagements.

## Technical Deep-Dive

### Report Structure

A complete web application penetration test report contains the following sections:

```
1. Cover Page
2. Document Control (version, classification, distribution)
3. Table of Contents
4. Executive Summary
5. Scope and Methodology
6. Findings Summary (table with severity distribution)
7. Detailed Findings (sorted by severity)
8. Positive Observations
9. Appendices
   A. Tools Used
   B. Severity Rating Methodology
   C. CVSS Score Breakdown (per finding)
   D. Raw Evidence / Screenshots
   E. Retest Results (if applicable)
```

### Executive Summary Writing Guidance

The executive summary is written for a non-technical audience (CISO, CTO, board members, compliance officers). It should:

- Be 1-2 pages maximum
- State the overall security posture in plain language (e.g., "The application contains critical vulnerabilities that could allow an external attacker to access all customer data without authentication")
- Quantify findings by severity (e.g., "3 Critical, 5 High, 8 Medium, 4 Low, 6 Informational")
- Highlight the top 3-5 risks in business impact terms
- Provide strategic recommendations (not technical fixes)
- Compare to previous assessments if available (trend analysis)
- Avoid jargon -- "SQL injection allowing database extraction" becomes "a flaw that allows attackers to steal the entire customer database"

**Template:**

```
EXECUTIVE SUMMARY

[Organization] engaged [Testing Company] to perform a [black/grey/white]-box
web application penetration test of [application name] between [dates].

Overall Assessment: [Critical / High / Moderate / Low / Minimal Risk]

[Testing Company] identified [N] vulnerabilities across the application:
- Critical: [N] -- Require immediate remediation
- High: [N] -- Should be addressed within [timeframe]
- Medium: [N] -- Should be addressed in the next development cycle
- Low: [N] -- Address as part of ongoing security improvements
- Informational: [N] -- Best practice recommendations

Key Risks:
1. [Business-impact description of most critical finding]
2. [Business-impact description of second most critical finding]
3. [Business-impact description of third most critical finding]

Strategic Recommendations:
1. [High-level recommendation addressing root cause patterns]
2. [Process or architecture recommendation]
3. [Security program recommendation]

[Optional: Comparison to previous assessment results]
```

### Individual Finding Format

Each finding follows a consistent format that enables reproduction, risk assessment, and remediation.

```
FINDING: [ID]-[NUMBER]  [FINDING TITLE]

Severity: [Critical / High / Medium / Low / Informational]
CVSS 3.1 Score: [0.0-10.0] ([Vector String])
OWASP Category: [WSTG Category]
CWE: [CWE-XXX]
Affected Component: [URL / endpoint / function]
Status: [New / Retest-Open / Retest-Closed]

DESCRIPTION
[Clear explanation of the vulnerability, what it is, and why it exists.
Written so a developer unfamiliar with security can understand it.
Include relevant technical context about the vulnerable component.]

IMPACT
[Specific business and technical impact. What can an attacker achieve?
Quantify where possible: "access to all 50,000 customer records"
rather than "access to customer data."]

REPRODUCTION STEPS
1. [Navigate to URL]
2. [Perform action with specific input]
3. [Observe result]
[Include exact payloads, parameters, and headers used]
[Include request/response pairs where relevant]

EVIDENCE
[Screenshot with annotations]
[HTTP request/response snippets]
[Relevant code snippets (for white-box)]

REMEDIATION
[Specific, actionable fix guidance. Include code examples where helpful.
Reference authoritative sources (OWASP, vendor documentation).
Provide both immediate mitigation and long-term solution if different.]

REFERENCES
- [CVE if applicable]
- [OWASP reference]
- [CWE reference]
- [Vendor advisory if applicable]
```

### Severity Rating Methodology (CVSS 3.1)

Use CVSS 3.1 Base Score as the primary severity metric. This provides an industry-standard, reproducible rating that removes subjectivity.

**CVSS 3.1 Base Metrics for Common Web Vulnerabilities:**

| Metric | Values | Notes for Web App Context |
|--------|--------|--------------------------|
| Attack Vector (AV) | Network (N) | Almost always Network for web apps |
| Attack Complexity (AC) | Low (L) / High (H) | Low if exploit is straightforward; High if requires specific conditions |
| Privileges Required (PR) | None (N) / Low (L) / High (H) | None = unauthenticated; Low = standard user; High = admin |
| User Interaction (UI) | None (N) / Required (R) | Required for XSS, CSRF, clickjacking |
| Scope (S) | Unchanged (U) / Changed (C) | Changed if impact crosses security boundary (e.g., XSS affecting other users) |
| Confidentiality (C) | None (N) / Low (L) / High (H) | Based on data sensitivity accessible |
| Integrity (I) | None (N) / Low (L) / High (H) | Based on what can be modified |
| Availability (A) | None (N) / Low (L) / High (H) | Based on disruption potential |

**Severity Thresholds:**

| Score Range | Severity | Color | SLA Guidance |
|-------------|----------|-------|-------------|
| 9.0 - 10.0 | Critical | Red | Remediate within 24-72 hours |
| 7.0 - 8.9 | High | Orange | Remediate within 1-2 weeks |
| 4.0 - 6.9 | Medium | Yellow | Remediate within 30-90 days |
| 0.1 - 3.9 | Low | Blue | Remediate in next release cycle |
| 0.0 | Informational | Gray | Address as best practice |

**Contextual Adjustments:**

CVSS provides a base score, but real-world severity should consider:
- Business criticality of the affected application
- Sensitivity of accessible data (PCI, PHI, PII)
- Existing compensating controls (WAF rules, monitoring)
- Exploitability in the specific environment
- Regulatory implications

Document any contextual adjustments with justification.

### Sample Findings by Severity

#### Critical Finding Example

```
FINDING: WEB-001  SQL Injection in Product Search Allows Full Database Extraction

Severity: Critical
CVSS 3.1 Score: 9.8 (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)
OWASP Category: WSTG-INPV-05
CWE: CWE-89
Affected Component: https://app.example.com/api/v2/products/search
Status: New

DESCRIPTION
The product search API endpoint is vulnerable to SQL injection via the
"category" parameter. User-supplied input is concatenated directly into
a SQL query without parameterization or input validation. This allows
an unauthenticated attacker to execute arbitrary SQL statements against
the backend PostgreSQL database.

IMPACT
An attacker can extract the entire database contents, including:
- 47,000 customer records (names, emails, hashed passwords, addresses)
- Payment transaction history (last 4 digits of card numbers)
- Administrative credentials
Additionally, the database user has FILE privileges, potentially
allowing file system read/write on the database server.

REPRODUCTION STEPS
1. Send the following request:
   GET /api/v2/products/search?category=electronics'+UNION+SELECT+
   username,password,email,NULL,NULL+FROM+users--&page=1
2. The response includes user credentials from the users table
3. Confirmed with sqlmap: sqlmap -u "https://app.example.com/api/v2/
   products/search?category=test" -p category --dbms=postgresql --dump

REMEDIATION
- Immediately implement parameterized queries for the search endpoint
- Audit all database queries application-wide for concatenation patterns
- Apply principle of least privilege to the database user (remove FILE)
- Implement input validation (allowlist for category values)
- Deploy a WAF rule as an immediate mitigation while code is patched
```

#### High Finding Example

```
FINDING: WEB-002  Insecure Direct Object Reference in Order API

Severity: High
CVSS 3.1 Score: 7.5 (AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N)
OWASP Category: WSTG-ATHZ-04
CWE: CWE-639
Affected Component: https://app.example.com/api/v2/orders/{orderId}
Status: New

DESCRIPTION
The order retrieval API endpoint does not verify that the authenticated
user is the owner of the requested order. Any authenticated user can
access any other user's order details by iterating order IDs.

IMPACT
An authenticated attacker can access all customer orders, including
shipping addresses, order contents, pricing, and partial payment
information. Order IDs are sequential integers, making enumeration
trivial.

REPRODUCTION STEPS
1. Authenticate as testuser1 (User ID: 1001)
2. Request own order: GET /api/v2/orders/5001 (returns order data)
3. Request another user's order: GET /api/v2/orders/5002
4. Response 200 OK with full order details for a different user

REMEDIATION
- Implement authorization checks verifying the authenticated user
  owns the requested resource before returning data
- Replace sequential integer IDs with UUIDs to reduce enumeration risk
- Implement rate limiting on the orders endpoint
- Add logging for cross-user access attempts
```

#### Medium Finding Example

```
FINDING: WEB-003  Reflected Cross-Site Scripting in Error Page

Severity: Medium
CVSS 3.1 Score: 6.1 (AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N)
OWASP Category: WSTG-INPV-01
CWE: CWE-79
Affected Component: https://app.example.com/error?message=
Status: New

DESCRIPTION
The custom error page reflects the "message" parameter value into
the page without output encoding, allowing injection of arbitrary
HTML and JavaScript.

IMPACT
An attacker can craft a malicious URL that, when clicked by a victim,
executes JavaScript in the victim's browser session. This can be used
to steal session cookies, perform actions as the victim, or redirect
to phishing pages.

REPRODUCTION STEPS
1. Navigate to: https://app.example.com/error?message=
   <script>alert(document.cookie)</script>
2. JavaScript executes in the browser context

REMEDIATION
- Implement context-appropriate output encoding for all reflected values
- Deploy Content Security Policy (CSP) headers to mitigate XSS impact
- Consider removing the dynamic message parameter entirely
```

#### Low Finding Example

```
FINDING: WEB-004  Missing Security Headers

Severity: Low
CVSS 3.1 Score: 3.1 (AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N)
OWASP Category: WSTG-CONF-07
CWE: CWE-693
Affected Component: All application responses
Status: New

DESCRIPTION
Several recommended security headers are missing from HTTP responses:
- X-Content-Type-Options: nosniff
- X-Frame-Options: DENY (or SAMEORIGIN)
- Referrer-Policy
- Permissions-Policy

IMPACT
Missing headers reduce defense-in-depth protections. While not directly
exploitable alone, they increase the impact of other vulnerabilities
(e.g., missing X-Frame-Options enables clickjacking if a CSRF
vulnerability exists).

REMEDIATION
Add the following headers to all responses at the web server or
application framework level:
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=()
```

#### Informational Finding Example

```
FINDING: WEB-005  Server Version Disclosed in HTTP Headers

Severity: Informational
CVSS 3.1 Score: 0.0
OWASP Category: WSTG-INFO-02
CWE: CWE-200
Affected Component: All responses (Server: nginx/1.24.0)
Status: New

DESCRIPTION
The web server discloses its software and version in the Server HTTP
response header. While not a vulnerability itself, this information
aids attackers in identifying applicable exploits.

REMEDIATION
Configure nginx to suppress version information:
  server_tokens off;
```

### Screenshot and Evidence Best Practices

**Screenshots:**
- Annotate with red boxes/arrows highlighting the relevant part
- Include the URL bar to confirm the target
- Redact any real user data that is not part of the finding
- Use consistent image quality and sizing
- Name files systematically: `WEB-001_sqli_response.png`

**HTTP Request/Response Evidence:**
- Include full request headers and body for reproduction
- Highlight the injected payload and the vulnerable parameter
- Show the relevant portion of the response (not 500 lines of HTML)
- Use code blocks with syntax highlighting
- Include timestamps for time-sensitive findings

**General Evidence Principles:**
- Every finding must have sufficient evidence for independent reproduction
- Evidence should demonstrate impact, not just vulnerability existence
- Chain evidence for multi-step attacks (screenshot each step)
- Store raw evidence (Burp state files, scan exports) for appendix delivery

### Remediation Priority Guidance

Beyond CVSS severity, recommend remediation priority based on:

| Factor | Higher Priority | Lower Priority |
|--------|----------------|----------------|
| Exploitability | Automated/trivial exploit | Complex, requires chaining |
| Data sensitivity | PCI, PHI, PII exposed | Non-sensitive data |
| User exposure | All users affected | Single user/rare scenario |
| External vs. internal | Internet-facing | Requires internal access |
| Compensating controls | None exist | WAF/monitoring in place |
| Fix complexity | Simple configuration change | Architecture redesign |

Recommend grouping related findings for efficient remediation. For example, if multiple IDOR findings exist, address the root cause (missing authorization middleware) rather than patching each endpoint individually.

## Detection & Mitigation Awareness

From a defensive perspective, report findings should map to:
- Detection opportunities (what log entries or alerts should have caught this)
- Monitoring recommendations (new detection rules to implement)
- Architectural improvements (defense-in-depth gaps revealed)

Include a "Detection Gap Analysis" section when the engagement reveals that critical vulnerabilities would not have been detected by existing monitoring.

## Cross-References

- [Engagement Workflow](engagement-workflow.md)
- [Testing Checklists](testing-checklists.md)
- [Scoping and Rules of Engagement](scoping-and-rules-of-engagement.md)

## References

- CVSS 3.1 Specification: https://www.first.org/cvss/v3.1/specification-document
- CVSS 3.1 Calculator: https://www.first.org/cvss/calculator/3.1
- OWASP Web Security Testing Guide: https://owasp.org/www-project-web-security-testing-guide/
- CWE (Common Weakness Enumeration): https://cwe.mitre.org/
- OWASP Vulnerability Disclosure Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Vulnerability_Disclosure_Cheat_Sheet.html
- Dradis Framework (reporting tool): https://dradisframework.com/
- PlexTrac (reporting platform): https://plextrac.com/
