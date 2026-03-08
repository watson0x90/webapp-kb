# Web Application Penetration Test Engagement Workflow

> **OWASP Mapping:** N/A (Methodology)
> **Detection Risk:** N/A
> **Impact Risk:** N/A

---

## Strategic Overview

A structured engagement workflow is the backbone of every professional web application penetration test. Without a repeatable process, testers miss vulnerabilities, waste time on low-value targets, and deliver inconsistent results. This document defines the full lifecycle from initial client contact through final debrief, with practical guidance on time allocation and approach variations for black-box, grey-box, and white-box engagements.

The workflow must balance thoroughness with efficiency. Most web app pentests operate under tight time constraints (typically 5-15 business days), so disciplined phase transitions and clear deliverables at each stage are essential.

## Technical Deep-Dive

### Engagement Lifecycle

```
+-------------------+     +-------------------+     +-------------------+
| PRE-ENGAGEMENT    | --> | RECONNAISSANCE    | --> | MAPPING &         |
| - NDA / MSA       |     | - Passive recon   |     |   ANALYSIS        |
| - Scope agreement |     | - Active recon    |     | - Crawl / spider  |
| - Authorization   |     | - Tech profiling  |     | - Sitemap build   |
| - Scheduling      |     |                   |     | - Entry points    |
+-------------------+     +-------------------+     +-------------------+
        |                                                     |
        v                                                     v
+-------------------+     +-------------------+     +-------------------+
| REPORTING &       | <-- | EXPLOITATION &    | <-- | VULNERABILITY     |
|   DEBRIEF         |     |   VALIDATION      |     |   DISCOVERY       |
| - Draft report    |     | - PoC development |     | - Automated scan  |
| - Client review   |     | - Impact demo     |     | - Manual testing  |
| - Final delivery  |     | - Pivoting (if    |     | - Business logic  |
| - Retest (opt.)   |     |   scoped)         |     | - OWASP coverage  |
+-------------------+     +-------------------+     +-------------------+
```

### Phase 1: Pre-Engagement

This phase occurs before any technical work begins. Skipping or rushing it leads to scope creep, legal exposure, and misaligned expectations.

**Key Activities:**

1. **Initial Contact and Scoping Call** -- Understand the client's goals, compliance drivers (PCI DSS, SOC 2, regulatory), application architecture at a high level, and any previous testing history.

2. **NDA and Master Services Agreement** -- Execute mutual NDA before discussing application details. The MSA or Statement of Work (SoW) should cover liability, data handling, and IP ownership of findings.

3. **Scope Definition** -- Document all in-scope targets (URLs, APIs, mobile backends), out-of-scope systems, testing restrictions, and acceptable test types. See [Scoping and Rules of Engagement](scoping-and-rules-of-engagement.md) for detailed guidance.

4. **Authorization Letter** -- Obtain signed written authorization from someone with legal authority over the target systems. This is non-negotiable.

5. **Credential and Access Provisioning** -- For grey-box and white-box tests, arrange test accounts at each privilege level, VPN access, source code repository access, and any required API keys.

6. **Scheduling** -- Agree on testing windows, communication channels, emergency contacts, and status update cadence.

**Deliverable:** Signed SoW, authorization letter, scope document, provisioned access.

### Phase 2: Reconnaissance

Gather intelligence about the target application, its technology stack, and its attack surface before interacting heavily with it.

**Passive Reconnaissance:**
- DNS enumeration (subdomains, MX, TXT records)
- Certificate transparency log analysis
- OSINT on developers, technologies, and third-party integrations
- Google dorking for exposed panels, files, and error messages
- GitHub/GitLab search for leaked credentials, API keys, and configuration files
- Wayback Machine for historical endpoints and removed functionality

**Active Reconnaissance:**
- Technology fingerprinting (Wappalyzer, WhatWeb, HTTP headers)
- Web server identification and version detection
- WAF detection (wafw00f, manual header analysis)
- TLS configuration analysis (testssl.sh, SSL Labs)
- Port scanning of web-adjacent services (if in scope)

**Approach Variations:**
- **Black-box:** Heavy reliance on passive recon; treat the application as an unauthenticated outsider would.
- **Grey-box:** Supplement recon with provided documentation, architecture diagrams, and credential sets.
- **White-box:** Review source code and deployment configs alongside recon; identify framework-specific vulnerability patterns early.

### Phase 3: Mapping and Analysis

Build a comprehensive map of the application's attack surface.

**Key Activities:**
- Crawl/spider all pages and forms using Burp Suite or ZAP
- Manually browse the application to discover JavaScript-rendered content and dynamic functionality
- Identify all entry points: forms, URL parameters, headers, cookies, file uploads, WebSocket endpoints, API endpoints
- Map authentication and authorization boundaries
- Identify data flows: where user input enters, how it is processed, where it is stored and rendered
- Document business-critical functionality (payment processing, user management, data export)
- Review robots.txt, sitemap.xml, and JavaScript files for hidden endpoints
- For APIs: import OpenAPI/Swagger specs, Postman collections, or GraphQL introspection results

**Deliverable:** Annotated sitemap, entry point inventory, preliminary attack surface assessment.

### Phase 4: Vulnerability Discovery

Systematically test for vulnerabilities across the OWASP Web Security Testing Guide (WSTG) categories.

**Automated Testing:**
- Run authenticated vulnerability scans (Burp Scanner, Nuclei, Nikto)
- API-specific scanning (if applicable)
- Review scan results for false positives before including in findings

**Manual Testing:**
- Injection testing (SQL, NoSQL, LDAP, OS command, template, header)
- Authentication testing (brute force policy, credential stuffing vectors, MFA bypass)
- Authorization testing (IDOR, privilege escalation, forced browsing)
- Session management testing (fixation, prediction, cookie security attributes)
- Business logic testing (race conditions, workflow bypass, price manipulation)
- Client-side testing (XSS -- reflected, stored, DOM-based; open redirect; clickjacking)
- File upload testing (type bypass, path traversal, web shell upload)
- Information disclosure (error messages, stack traces, debug endpoints)
- Cryptographic issues (weak algorithms, key management, transport security)

**Approach Variations:**
- **Black-box:** Test only what is discoverable; may miss internal-only functionality.
- **Grey-box:** Test across multiple user roles; verify horizontal and vertical access control.
- **White-box:** Combine SAST findings with dynamic testing; prioritize code paths with unsafe patterns (e.g., raw SQL concatenation, unsafe deserialization).

### Phase 5: Exploitation and Validation

Develop proof-of-concept exploits that demonstrate real impact without causing harm.

**Guidelines:**
- Validate every finding manually; never report a raw scanner output without confirmation
- Craft PoCs that demonstrate the minimum impact necessary to prove the vulnerability
- Avoid actions that could cause data loss, service disruption, or affect real users
- For critical findings (RCE, SQLi with data access, authentication bypass), notify the client immediately per the escalation procedure
- If post-exploitation is in scope, demonstrate lateral movement potential, data access, and privilege escalation paths
- Document exact reproduction steps with timestamps, request/response pairs, and screenshots

**Deliverable:** Validated finding list with PoC evidence.

### Phase 6: Reporting and Debrief

Translate technical findings into actionable intelligence for both technical and executive audiences.

**Report Components:**
- Executive summary (business risk, overall posture, key recommendations)
- Methodology summary
- Findings sorted by severity (Critical > High > Medium > Low > Informational)
- Each finding: description, CVSS score, reproduction steps, evidence, remediation guidance
- Appendices: tools used, scan outputs, raw data

See [Reporting Templates](reporting-templates.md) for detailed format guidance.

**Debrief Process:**
1. Deliver draft report for client factual review (3-5 business days)
2. Incorporate client feedback and corrections
3. Deliver final report
4. Conduct walkthrough call with technical and management stakeholders
5. Offer retest window (typically 30-90 days) to validate remediation

### Time Allocation Guidance

For a standard 10-day web application pentest:

| Phase | Days | Percentage | Notes |
|-------|------|------------|-------|
| Pre-engagement | 0.5 | 5% | Often overlaps with scheduling |
| Reconnaissance | 1 | 10% | Heavier for black-box |
| Mapping & Analysis | 1.5 | 15% | Critical for complex apps |
| Vulnerability Discovery | 4 | 40% | Bulk of testing effort |
| Exploitation & Validation | 1.5 | 15% | PoC development and verification |
| Reporting | 1.5 | 15% | Starts during testing, finalized at end |

Adjust these ratios based on application complexity, scope breadth, and engagement type. White-box tests may shift time from recon into code review during the discovery phase.

### Black-Box vs. Grey-Box vs. White-Box

| Aspect | Black-Box | Grey-Box | White-Box |
|--------|-----------|----------|-----------|
| Access level | No credentials, no docs | Test accounts, partial docs | Source code, full docs, admin access |
| Realism | Simulates external attacker | Simulates compromised user | Simulates insider or thorough audit |
| Coverage | Lowest | Moderate | Highest |
| Time efficiency | Least efficient | Balanced | Most efficient per finding |
| Best for | External threat simulation | Role-based access testing | Comprehensive security audit |
| Common drivers | Compliance, vendor assessment | Annual pentest, PCI DSS | Pre-release security review |

## Detection & Mitigation Awareness

Defenders should expect to see the following during a properly scoped engagement:
- Increased traffic from the tester's source IP(s)
- Automated scanner signatures in WAF and IDS logs
- Unusual authentication patterns (failed logins, role switching)
- Potential alerts from SIEM on injection payloads and scanning patterns

To avoid disruption, communicate the testing window and source IPs to the SOC team in advance. Whitelisting the tester's IP in the WAF is a business decision -- testing with the WAF active provides a more realistic assessment, but may reduce coverage of underlying vulnerabilities.

## Cross-References

- [Scoping and Rules of Engagement](scoping-and-rules-of-engagement.md)
- [Reporting Templates](reporting-templates.md)
- [Testing Checklists](testing-checklists.md)
- [Web Application Threat Modeling](webapp-threat-modeling.md)

## References

- OWASP Web Security Testing Guide (WSTG) v4.2: https://owasp.org/www-project-web-security-testing-guide/
- PTES (Penetration Testing Execution Standard): http://www.pentest-standard.org/
- NIST SP 800-115 Technical Guide to Information Security Testing: https://csrc.nist.gov/publications/detail/sp/800-115/final
- CREST Penetration Testing Guide: https://www.crest-approved.org/
- OWASP Testing Guide Checklist: https://github.com/OWASP/wstg/tree/master/checklists
