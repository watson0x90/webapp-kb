# Scoping and Rules of Engagement

> **OWASP Mapping:** N/A (Methodology)
> **Detection Risk:** N/A
> **Impact Risk:** N/A

---

## Strategic Overview

Scope definition and rules of engagement are the legal and operational foundation of every web application penetration test. A poorly defined scope leads to missed vulnerabilities on forgotten assets, legal exposure from testing unauthorized systems, and disputes over deliverables. This document provides a practical framework for defining what to test, how to test it, and what guardrails must be in place before any packet leaves the tester's machine.

Every engagement should have a written, signed scope document before technical work begins. Verbal agreements are insufficient -- the scope document is your authorization to perform activities that would otherwise be illegal.

## Technical Deep-Dive

### Scope Definition

#### Target Identification

Define all in-scope targets with precision. Ambiguity in scope is a liability for both the tester and the client.

**Web Application Targets:**
- Primary application URLs (e.g., `https://app.example.com`)
- Staging/QA environments (e.g., `https://staging.example.com`)
- API endpoints (e.g., `https://api.example.com/v2/*`)
- WebSocket endpoints
- GraphQL endpoints
- Subdomains (explicitly listed or wildcard: `*.example.com`)
- Mobile application backends (if in scope)

**Network-Level Scope (if applicable):**
- IP addresses or CIDR ranges hosting the application
- Specific ports (typically 80, 443, 8080, 8443)
- Load balancer and CDN considerations

**Authentication Scope:**
- Number and types of user roles to test
- Whether admin/privileged access testing is included
- Multi-tenancy boundaries (test within a single tenant only, or cross-tenant)
- SSO/federated identity considerations

#### Out-of-Scope Exclusions

Explicitly document what must not be tested. Common exclusions:

- Production databases (test against staging copies only)
- Denial-of-service testing
- Social engineering of client employees
- Physical security testing
- Third-party integrations (payment processors, identity providers) unless explicitly authorized
- Specific URL paths or functionality (e.g., `/admin/delete-all-data`)
- Other tenants' data in multi-tenant applications

### Authorization Documentation

#### The Authorization Letter

Also called a "get-out-of-jail letter" or "permission to test" letter. This document must:

1. **Identify the authorizing party** -- Name, title, and confirmation they have legal authority over the target systems
2. **Specify the target systems** -- Reference the scope document by name or include targets inline
3. **Define the testing window** -- Start date, end date, and permitted hours
4. **Name the testing team** -- Company name and individual testers
5. **List source IP addresses** -- All IPs from which testing will originate
6. **State permitted activities** -- Types of testing authorized (vulnerability scanning, manual exploitation, etc.)
7. **Include signatures** -- Both the authorizing party and the testing lead

**Sample Authorization Letter Template:**

```
PENETRATION TESTING AUTHORIZATION

Date: [DATE]

I, [NAME], [TITLE] at [ORGANIZATION], hereby authorize [TESTING COMPANY]
to perform web application penetration testing against the following systems:

Target Systems:
- [URL/IP 1]
- [URL/IP 2]
- [API endpoint(s)]

Testing Window: [START DATE] through [END DATE]
Permitted Hours: [e.g., 24/7 or business hours only]

Authorized Testing Team:
- [Name 1] -- Source IP: [IP]
- [Name 2] -- Source IP: [IP]

Scope Document Reference: [DOCUMENT NAME/VERSION]

Permitted Activities:
- Automated vulnerability scanning
- Manual penetration testing
- Exploitation of discovered vulnerabilities (proof-of-concept only)
- [Additional activities as agreed]

Excluded Activities:
- Denial of service testing
- [Other exclusions]

Emergency Contact: [NAME] -- [PHONE] -- [EMAIL]

Signature: ____________________
Name: [NAME]
Title: [TITLE]
Date: [DATE]
```

### Legal Considerations

#### Applicable Laws

Web application penetration testing intersects with computer crime legislation in every jurisdiction. Key statutes:

**United States:**
- Computer Fraud and Abuse Act (CFAA), 18 U.S.C. 1030 -- Unauthorized access to computer systems. Written authorization is the primary defense.
- State-level computer crime statutes vary significantly. Some states (e.g., California) have broader definitions of unauthorized access.
- DMCA considerations if testing involves circumventing access controls or DRM.

**United Kingdom:**
- Computer Misuse Act 1990 -- Sections 1-3 cover unauthorized access, intent to commit further offenses, and unauthorized modification.
- Investigatory Powers Act 2016 -- Relevant if testing involves interception of communications.

**European Union:**
- NIS2 Directive -- May require penetration testing for entities in scope.
- GDPR -- If testing involves access to personal data, data processing agreements may be required.
- National implementations of the Budapest Convention vary by member state.

**General Guidance:**
- Always obtain authorization from the legal owner of the systems, not just the IT department
- For cloud-hosted applications, verify whether the cloud provider's acceptable use policy requires notification (AWS, Azure, and GCP have specific penetration testing policies)
- For applications hosted in a different jurisdiction than the tester, consider the laws of both locations
- Retain all authorization documentation for a minimum of 3 years

### Communication Protocols

#### Emergency Contacts

Establish a communication chain before testing begins:

| Role | Name | Phone | Email | Escalation Tier |
|------|------|-------|-------|-----------------|
| Primary technical contact | | | | Tier 1 |
| Secondary technical contact | | | | Tier 1 |
| Security team lead | | | | Tier 2 |
| CISO / VP Security | | | | Tier 3 |
| Legal contact | | | | As needed |

#### Escalation Triggers

Define what findings require immediate notification:

- **Critical severity** -- Remote code execution, SQL injection with data access, authentication bypass to admin, active compromise indicators
- **Data exposure** -- Discovery of PII, credentials, or sensitive data in unexpected locations
- **Active threats** -- Evidence of existing compromise (web shells, unauthorized accounts, exfiltration indicators)
- **Service impact** -- Any unintended disruption caused by testing activities

**Escalation Timeline:**
- Critical findings: Notify within 1 hour via phone call
- Active compromise indicators: Notify immediately via phone call
- Service disruption: Notify immediately, cease testing on affected system

#### Status Updates

- Daily summary emails during active testing (findings count by severity, areas tested, blockers)
- Midpoint check-in call for engagements longer than 5 days
- Immediate notification for any testing delays or blockers

### Testing Windows and Restrictions

**Common Restrictions:**
- Business hours only (e.g., 09:00-17:00 local time)
- 24/7 testing permitted (typical for staging environments)
- Blackout periods (month-end processing, marketing campaigns, product launches)
- Rate limiting requirements (max requests per second to avoid triggering protections or impacting performance)

**Testing Environment Considerations:**
- Production vs. staging -- production testing requires extra caution
- Shared environments -- other tenants or users may be affected
- Data sensitivity -- test data vs. real data handling requirements
- Backup verification -- confirm backups exist before testing against production

### Rate Limiting and DoS Considerations

Even without explicit DoS testing authorization, normal penetration testing activities can cause service degradation:

- **Automated scanning** -- Configure scanners to respect rate limits (Burp Suite: throttle to 5-10 requests/second for production, higher for staging)
- **Brute force testing** -- Limit credential testing to small sample sets; validate lockout policy rather than exhausting the credential space
- **Fuzzing** -- Monitor application health during fuzzing; have a rollback plan
- **File upload testing** -- Avoid filling disk space with large uploads
- **Resource-intensive operations** -- Be cautious with features like report generation, data export, or search that may consume significant server resources

### Third-Party Hosted Applications

Modern web applications frequently span multiple providers. Address each:

**Cloud Provider Policies:**
- **AWS** -- No prior approval needed for most penetration testing against your own assets. Prohibited: DNS zone walking via Route 53, DoS/DDoS, port flooding. See AWS Penetration Testing Policy.
- **Azure** -- No prior approval needed. Follow the Microsoft Cloud Penetration Testing Rules of Engagement. DoS testing requires separate approval through Azure DDoS Testing program.
- **GCP** -- No prior approval needed for testing against your own projects. Follow GCP Acceptable Use Policy.

**CDN and WAF Providers:**
- If the application sits behind Cloudflare, Akamai, or similar: the client must confirm whether testing should target the origin directly or through the CDN
- WAF bypass testing may require coordination with the CDN provider
- Source IP whitelisting at the CDN level may be necessary for effective testing

**Third-Party Integrations:**
- Payment processors (Stripe, PayPal): typically out of scope; test only the integration points
- Identity providers (Okta, Auth0): test the application's implementation, not the IdP itself
- Analytics and tracking services: generally out of scope

### Sample Scope Document Template

```
WEB APPLICATION PENETRATION TEST -- SCOPE DOCUMENT
Version: [X.X]
Date: [DATE]
Client: [ORGANIZATION]
Testing Provider: [COMPANY]

1. ENGAGEMENT TYPE
   [ ] Black-box  [ ] Grey-box  [ ] White-box

2. IN-SCOPE TARGETS
   | Target | Type | Environment | Notes |
   |--------|------|-------------|-------|
   | https://app.example.com | Web App | Production | Primary target |
   | https://api.example.com/v2/* | REST API | Production | Authenticated |
   | https://staging.example.com | Web App | Staging | Full testing |

3. OUT-OF-SCOPE
   - https://admin.example.com/dangerous-endpoint
   - Third-party payment processing (Stripe)
   - DoS/DDoS testing
   - Social engineering

4. TEST ACCOUNTS
   | Role | Username | Access Level | Notes |
   |------|----------|-------------|-------|
   | Standard user | testuser1 | Basic | Tenant A |
   | Standard user | testuser2 | Basic | Tenant B (cross-tenant) |
   | Manager | testmanager | Elevated | Approve workflows |
   | Admin | testadmin | Full | If admin testing in scope |

5. TESTING WINDOW
   Start: [DATE]  End: [DATE]
   Hours: [24/7 | Business hours | Custom]
   Blackout periods: [None | Specify]

6. RATE LIMITING
   Max requests/second: [N]
   Brute force limit: [N attempts]

7. COMMUNICATION
   Primary contact: [Name, Phone, Email]
   Escalation contact: [Name, Phone, Email]
   Status updates: [Daily email | As needed]
   Secure file transfer: [Method]

8. DELIVERABLES
   - Draft report: [DATE]
   - Client review period: [N days]
   - Final report: [DATE]
   - Debrief call: [DATE]
   - Retest window: [DATE RANGE]

9. SPECIAL CONSIDERATIONS
   [Data handling requirements, compliance requirements,
    specific concerns, previous findings to revalidate]

Approved by:
Client: ________________  Date: ________
Tester: ________________  Date: ________
```

## Detection & Mitigation Awareness

From a defender's perspective, a well-scoped engagement provides an opportunity to validate monitoring and response capabilities. The SOC should:

- Be notified of the testing window and source IPs (whether to whitelist is a separate decision)
- Monitor for tester activity as a purple-team exercise
- Validate that critical findings would have triggered alerts in normal operations
- Use the engagement to tune detection rules and reduce false positive rates

If the SOC is not notified (a "blind" test), ensure at least one senior security leader and legal counsel are aware to prevent incident response escalation.

## Cross-References

- [Engagement Workflow](engagement-workflow.md)
- [Reporting Templates](reporting-templates.md)
- [Web Application Threat Modeling](webapp-threat-modeling.md)

## References

- OWASP Web Security Testing Guide -- Pre-engagement: https://owasp.org/www-project-web-security-testing-guide/
- AWS Penetration Testing Policy: https://aws.amazon.com/security/penetration-testing/
- Microsoft Cloud Penetration Testing Rules of Engagement: https://www.microsoft.com/en-us/msrc/pentest-rules-of-engagement
- GCP Acceptable Use Policy: https://cloud.google.com/terms/aup
- CREST Code of Conduct: https://www.crest-approved.org/code-of-conduct/
- CFAA, 18 U.S.C. 1030: https://www.law.cornell.edu/uscode/text/18/1030
- Computer Misuse Act 1990: https://www.legislation.gov.uk/ukpga/1990/18/contents
