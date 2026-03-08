# Web Application Threat Modeling

> **OWASP Mapping:** N/A (Methodology)
> **Detection Risk:** N/A
> **Impact Risk:** N/A

---

## Strategic Overview

Threat modeling transforms a web application penetration test from a checklist exercise into a risk-driven assessment. By understanding what an application does, how data flows through it, and where trust boundaries exist, a tester can prioritize effort on the areas most likely to yield impactful vulnerabilities. A 30-minute threat modeling exercise at the start of an engagement consistently produces better results than jumping straight into scanning.

Threat modeling is particularly valuable for grey-box and white-box engagements where documentation, architecture diagrams, or source code are available. Even in black-box scenarios, building a lightweight threat model from reconnaissance findings sharpens focus and prevents the tester from spending disproportionate time on low-risk functionality.

## Technical Deep-Dive

### STRIDE Methodology Applied to Web Applications

STRIDE is a threat classification framework developed by Microsoft. Each letter represents a category of threat. When applied to web application components, it guides systematic identification of attack vectors.

| Threat Category | Description | Web App Examples |
|----------------|-------------|-----------------|
| **S**poofing | Impersonating another user or system | Session hijacking, credential stuffing, JWT forgery, cookie theft, OAuth token theft |
| **T**ampering | Modifying data or code | SQL injection, parameter manipulation, request smuggling, stored XSS, file upload of web shells |
| **R**epudiation | Denying an action occurred | Insufficient logging, log injection, timestamp manipulation, anonymous actions without audit trail |
| **I**nformation Disclosure | Exposing data to unauthorized parties | IDOR, directory traversal, verbose error messages, source code disclosure, API over-fetching |
| **D**enial of Service | Making a service unavailable | Resource exhaustion via regex (ReDoS), zip bombs, excessive API calls, account lockout abuse |
| **E**levation of Privilege | Gaining higher access than authorized | Vertical privilege escalation, role manipulation, IDOR to admin functions, mass assignment |

**Applying STRIDE to a Web Application:**

For each component of the application (authentication module, API gateway, file upload handler, payment processor, admin panel), systematically ask:

1. Can an attacker spoof identity to this component?
2. Can an attacker tamper with data processed by this component?
3. Can an attacker perform actions without accountability?
4. Can this component leak sensitive information?
5. Can this component be made unavailable?
6. Can an attacker use this component to escalate privileges?

### Attack Tree Construction

Attack trees provide a structured way to enumerate paths to a specific goal. For web application testing, construct attack trees for the highest-value targets.

**Example: Attack Tree for "Access Another User's Data"**

```
Goal: Access another user's data
|
+-- 1. Bypass Authentication
|   +-- 1.1 Credential stuffing (leaked password databases)
|   +-- 1.2 Brute force (weak password policy)
|   +-- 1.3 Session hijacking (XSS to steal cookies)
|   +-- 1.4 Authentication bypass (logic flaw, SQL injection in login)
|   +-- 1.5 Password reset poisoning (host header injection)
|
+-- 2. Bypass Authorization
|   +-- 2.1 IDOR (predictable object references)
|   +-- 2.2 Forced browsing (direct URL access without auth check)
|   +-- 2.3 Parameter manipulation (role/tenant ID tampering)
|   +-- 2.4 GraphQL introspection + query manipulation
|   +-- 2.5 Mass assignment (modify user role via API)
|
+-- 3. Exploit Data Exposure
|   +-- 3.1 API over-fetching (response includes other users' data)
|   +-- 3.2 Cached responses (shared CDN cache poisoning)
|   +-- 3.3 Backup file exposure (database dumps in web root)
|   +-- 3.4 Error messages leaking user data
|
+-- 4. Server-Side Exploitation
    +-- 4.1 SQL injection (UNION-based data extraction)
    +-- 4.2 SSRF to internal services (bypassing network segmentation)
    +-- 4.3 XXE to read files containing user data
    +-- 4.4 Path traversal to database files or configs
```

Build similar trees for goals such as: "Achieve remote code execution," "Exfiltrate payment card data," "Gain administrative access," and "Disrupt service availability."

### Data Flow Diagram Analysis

Data flow diagrams (DFDs) are the core artifact of threat modeling. They map how data moves through the application and where trust boundaries exist.

**DFD Elements:**

| Element | Symbol | Description |
|---------|--------|-------------|
| External Entity | Rectangle | Users, external systems, third-party APIs |
| Process | Circle | Application logic, services, functions |
| Data Store | Parallel lines | Databases, file systems, caches, session stores |
| Data Flow | Arrow | Movement of data between elements |
| Trust Boundary | Dashed line | Separation between zones of trust |

**Key Trust Boundaries in Web Applications:**

1. **Internet to WAF/Load Balancer** -- Untrusted input enters the infrastructure
2. **WAF to Web Server** -- First layer of defense passed
3. **Web Server to Application Logic** -- Where input validation should occur
4. **Application to Database** -- Parameterized queries vs. concatenation
5. **Application to Internal Services** -- SSRF boundary
6. **Application to Third-Party APIs** -- Data leaving organizational control
7. **Client-Side to Server-Side** -- Never trust client-side validation
8. **Between Microservices** -- Service-to-service authentication

**Example DFD for a Typical Web Application:**

```
                    TRUST BOUNDARY: Internet
                    - - - - - - - - - - - - - - - - -
[Browser] --HTTPS--> [WAF/CDN] --HTTP--> [Load Balancer]
                    - - - - - - - - - - - - - - - - -
                    TRUST BOUNDARY: DMZ
                                          |
                                    [Web Server]
                                     /    |    \
                    TRUST BOUNDARY: Application Layer
                    - - - - - - - - - - - - - - - - -
                  /           |              \
          [Auth Service] [App Logic]   [File Storage]
               |              |              |
          [User DB]    [App Database]   [S3 Bucket]
               |              |
          [Session     [Redis Cache]
           Store]
                    - - - - - - - - - - - - - - - - -
                    TRUST BOUNDARY: Internal Services
                                    |
                          [Payment Gateway API]
                          [Email Service]
                          [Logging/SIEM]
```

**Analysis Process:**

For each data flow that crosses a trust boundary:
1. What data is transmitted? (credentials, PII, financial data, tokens)
2. How is it protected in transit? (TLS, encryption, signing)
3. How is input validated at the receiving end?
4. What happens if the data is malformed or malicious?
5. Are there rate limits or abuse protections?

### OWASP Threat Modeling Methodology

OWASP defines a four-step threat modeling process:

1. **Decompose the Application** -- Identify entry points, assets, trust levels, and create DFDs
2. **Determine and Rank Threats** -- Use STRIDE per element, attack trees, or attack libraries
3. **Determine Countermeasures and Mitigation** -- Map existing controls to identified threats
4. **Rate the Threats** -- Use DREAD or a qualitative risk rating to prioritize

**DREAD Risk Rating (per threat):**

| Factor | High (3) | Medium (2) | Low (1) |
|--------|----------|------------|---------|
| **D**amage potential | Full system compromise | Data leak, limited impact | Minor information disclosure |
| **R**eproducibility | Always reproducible | Reproducible with specific conditions | Difficult to reproduce |
| **E**xploitability | Automated tools, no auth needed | Requires authentication or moderate skill | Requires deep expertise |
| **A**ffected users | All users | Subset of users | Individual user |
| **D**iscoverability | Publicly known, obvious | Requires some investigation | Requires insider knowledge |

Sum the scores (5-15) to prioritize: 12-15 Critical, 9-11 High, 6-8 Medium, 5 Low.

### Prioritizing Testing Based on the Threat Model

After completing the threat model, map findings to testing priorities:

**Highest Priority (test first):**
- Components handling authentication and session management
- Authorization enforcement points (especially multi-tenant boundaries)
- Direct data access paths (APIs returning user data, file download endpoints)
- Payment and financial transaction processing
- Administrative interfaces

**Medium Priority:**
- Input handling for injection vulnerabilities
- File upload and processing functionality
- Email and notification systems (injection, spoofing)
- Search and reporting features (injection, information disclosure)
- User profile and settings management

**Lower Priority (test if time permits):**
- Static content and marketing pages
- Public-facing read-only information
- Logging and monitoring interfaces (unless admin-accessible)
- Help and documentation systems

### Example: Threat Model for an E-Commerce Application

**Application Description:** Online retail platform with product catalog, user accounts, shopping cart, payment processing, order management, and admin panel.

**Critical Assets:**
- Customer PII (names, addresses, emails)
- Payment card data (PCI DSS scope)
- Authentication credentials
- Order history and financial records
- Admin panel access

**Entry Points:**
1. Public product catalog (unauthenticated)
2. User registration and login
3. User profile management
4. Shopping cart and checkout
5. Payment processing integration
6. Order tracking
7. Product search
8. Product reviews and ratings
9. Contact/support forms
10. Admin panel
11. REST API for mobile app
12. Webhook endpoints (payment provider callbacks)

**High-Priority Threats (STRIDE Analysis):**

| Component | Threat | Category | Risk | Test Focus |
|-----------|--------|----------|------|------------|
| Login | Credential stuffing | Spoofing | High | Rate limiting, lockout, CAPTCHA |
| Checkout | Price manipulation | Tampering | Critical | Server-side price validation |
| Payment webhook | Spoofed callback | Spoofing | Critical | Signature verification |
| Order API | IDOR on order IDs | Info Disclosure | High | Authorization checks per object |
| Admin panel | Vertical priv esc | Elevation | Critical | Role enforcement, forced browsing |
| Product search | SQL injection | Tampering | High | Input sanitization, parameterized queries |
| Reviews | Stored XSS | Tampering | High | Output encoding, CSP |
| File upload (product images) | Web shell upload | Elevation | Critical | File type validation, storage isolation |
| User profile | Mass assignment | Elevation | Medium | Whitelist allowed fields |
| Password reset | Token prediction | Spoofing | High | Token entropy, expiration |

**Testing Priority Order:**
1. Payment flow (price manipulation, webhook spoofing, PCI data handling)
2. Authentication and session management (credential attacks, session fixation, password reset)
3. Authorization (IDOR across all endpoints, admin panel access, multi-tenant isolation)
4. Input validation (SQL injection on search, XSS on reviews, file upload bypass)
5. API security (mobile API authorization, rate limiting, data exposure)
6. Business logic (coupon abuse, inventory manipulation, race conditions on checkout)

## Detection & Mitigation Awareness

Threat modeling benefits defenders as much as attackers. Development teams should:

- Maintain living threat models that are updated with each major feature release
- Use threat model outputs to prioritize security control implementation
- Map threat model findings to automated security testing (SAST/DAST rules)
- Review threat models during architecture reviews and design sprints
- Use threat model priorities to allocate security champion effort across teams

Penetration testers should share their threat model with the client as part of the engagement deliverables. This artifact has ongoing value beyond the point-in-time test results.

## Cross-References

- [Engagement Workflow](engagement-workflow.md)
- [Testing Checklists](testing-checklists.md)
- [Attack Surface Identification](../03-mapping-and-analysis/attack-surface-identification.md)

## References

- OWASP Threat Modeling: https://owasp.org/www-community/Threat_Modeling
- Microsoft STRIDE: https://docs.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats
- Adam Shostack, "Threat Modeling: Designing for Security" (Wiley, 2014)
- OWASP Application Threat Modeling: https://owasp.org/www-community/Application_Threat_Modeling
- MITRE ATT&CK for Enterprise: https://attack.mitre.org/
- Carnegie Mellon SEI -- Introduction to Threat Modeling: https://insights.sei.cmu.edu/blog/threat-modeling-12-available-methods/
