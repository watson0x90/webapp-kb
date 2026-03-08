# Web Application Penetration Testing -- Technical Knowledge Base

A comprehensive, practitioner-focused knowledge base for web application penetration testing, aligned with the **OWASP Web Security Testing Guide (WSTG)**, **OWASP Top 10**, and **CWE** taxonomy. Burp Suite Professional workflows are integrated throughout as the primary interception proxy and testing platform, supplemented by open-source tooling where appropriate.

This knowledge base is designed for penetration testers, application security engineers, and bug bounty researchers who need structured, actionable reference material that bridges methodology with hands-on technique execution.

---

## Quick Navigation

| # | Section | Directory | Description |
|----|---------|-----------|-------------|
| 00 | [Methodology and Scoping](./00-methodology/README.md) | `00-methodology/` | Engagement lifecycle, scoping questionnaires, rules of engagement, threat modeling frameworks, report writing, and deliverable templates |
| 01 | [Burp Suite Fundamentals](./01-burp-suite-fundamentals/README.md) | `01-burp-suite-fundamentals/` | Proxy configuration, Scanner tuning, Repeater workflows, Intruder attack types, Sequencer analysis, BApp extensions, macro and session handling, CI/CD integration |
| 02 | [Reconnaissance](./02-reconnaissance/README.md) | `02-reconnaissance/` | Passive and active reconnaissance, technology fingerprinting, content discovery, JavaScript analysis, subdomain enumeration, certificate transparency, OSINT correlation |
| 03 | [Mapping and Analysis](./03-mapping-and-analysis/README.md) | `03-mapping-and-analysis/` | Application mapping, attack surface identification, API schema discovery, parameter analysis, entry point cataloging, authentication flow charting |
| 04 | [Authentication Attacks](./04-authentication-attacks/README.md) | `04-authentication-attacks/` | Brute force and credential stuffing, multi-factor authentication bypass, OAuth 2.0 and OpenID Connect exploitation, JWT attacks, SAML manipulation, session management weaknesses, password reset flaws |
| 05 | [Authorization Attacks](./05-authorization-attacks/README.md) | `05-authorization-attacks/` | Insecure direct object references (IDOR), vertical and horizontal privilege escalation, forced browsing, access control matrix testing, RBAC and ABAC bypass, parameter tampering |
| 06 | [Injection Attacks](./06-injection-attacks/README.md) | `06-injection-attacks/` | SQL injection (union, blind, error-based, time-based, out-of-band), NoSQL injection, OS command injection, server-side template injection (SSTI), LDAP injection, XPath injection, header injection, expression language injection |
| 07 | [Client-Side Attacks](./07-client-side-attacks/README.md) | `07-client-side-attacks/` | Cross-site scripting (reflected, stored, DOM-based, mutation XSS), cross-site request forgery (CSRF), clickjacking, CORS misconfiguration, Content Security Policy bypass, WebSocket hijacking, postMessage exploitation, prototype pollution |
| 08 | [Server-Side Attacks](./08-server-side-attacks/README.md) | `08-server-side-attacks/` | Server-side request forgery (SSRF), XML external entity injection (XXE), insecure deserialization, file upload and file inclusion vulnerabilities, path traversal, race conditions and TOCTOU, HTTP request smuggling, cache poisoning |
| 09 | [API and Modern Stack](./09-api-and-modern-stack/README.md) | `09-api-and-modern-stack/` | REST API testing, GraphQL introspection and attack patterns, gRPC security, WebSocket testing methodology, single-page application (SPA) security, serverless function exploitation, mobile backend testing, microservices architecture attacks |
| 10 | [Business Logic](./10-business-logic/README.md) | `10-business-logic/` | Logic flaw identification, payment and transaction manipulation, workflow bypass, rate limiting and anti-automation circumvention, mass assignment, coupon and discount abuse, state management attacks |
| 11 | [Cryptography and Tokens](./11-cryptography-and-tokens/README.md) | `11-cryptography-and-tokens/` | TLS/SSL configuration analysis, weak cipher identification, token predictability testing, cookie security attributes, key management weaknesses, cryptographic oracle attacks, padding oracle, hash length extension |
| 12 | [Error Handling and Information Disclosure](./12-error-handling-and-info-disclosure/README.md) | `12-error-handling-and-info-disclosure/` | Verbose error messages, debug and diagnostic endpoints, source code exposure, stack trace analysis, metadata leakage, backup file discovery, version disclosure, internal path exposure |
| 13 | [WAF and Filter Evasion](./13-waf-and-filter-evasion/README.md) | `13-waf-and-filter-evasion/` | WAF identification and fingerprinting, encoding and double-encoding bypass, payload mutation and obfuscation, input filter circumvention, HTTP parameter pollution, chunked transfer encoding abuse, WAF rule analysis |
| 14 | [Post-Exploitation](./14-post-exploitation/README.md) | `14-post-exploitation/` | Web shell deployment and detection, pivoting from web application context, data exfiltration techniques, database post-exploitation, cloud metadata service access, lateral movement from web tier, evidence collection |
| 15 | [Code Examples](./15-code-examples/README.md) | `15-code-examples/` | Burp Suite extensions (Java/Python), SQL injection automation scripts, XSS payload libraries, API testing harnesses, authentication bypass tooling, JWT manipulation utilities, custom wordlists, reporting automation |
| 16 | [Fuzzing Methodology](./16-fuzzing-methodology/README.md) | `16-fuzzing-methodology/` | Fuzzing fundamentals, parameter/API/header/WebSocket fuzzing, Turbo Intruder scripting, wordlist curation, mutation and generation techniques, AI/ML-augmented fuzzing with Ollama and scikit-learn |

---

## Key References

| Document | Description |
|----------|-------------|
| [OWASP Mapping Index](./OWASP_MAPPING_INDEX.md) | Cross-reference of all techniques mapped to OWASP WSTG test cases, Top 10 categories, and CWE identifiers |
| [Tools Arsenal](./TOOLS_ARSENAL.md) | Comprehensive catalog of web application testing tools organized by function, with installation notes and usage patterns |
| [Glossary](./GLOSSARY.md) | Definitions for web security terminology, protocol abbreviations, and attack class nomenclature |

---

## Knowledge Base Structure

Every technique file in this knowledge base follows a consistent six-part structure to ensure uniform depth and practical utility across all topics.

### 1. OWASP Mapping

Each file opens with a structured mapping block that ties the technique to established classification systems:

- **WSTG ID** -- The relevant OWASP Web Security Testing Guide test case identifier (e.g., WSTG-INPV-05 for SQL Injection)
- **OWASP Top 10 Category** -- The applicable Top 10 category and year (e.g., A03:2021 Injection)
- **CWE** -- The Common Weakness Enumeration identifier(s) that describe the underlying vulnerability class

This mapping enables testers to trace techniques back to compliance frameworks and standardized vulnerability taxonomies.

### 2. Strategic Overview

A concise explanation of the vulnerability class or technique, covering its significance in real-world engagements, prevalence data where available, and the conditions under which it manifests. This section answers "why does this matter" and "when will I encounter this."

### 3. Technical Deep-Dive

The core instructional content, presenting step-by-step exploitation methodology with concrete examples. Where applicable, this section includes:

- **Burp Suite workflows** demonstrating how to identify, confirm, and exploit the vulnerability using Proxy, Scanner, Repeater, Intruder, or extensions
- Raw HTTP request/response pairs illustrating the attack
- Tool command lines and expected output
- Variations and edge cases encountered in production environments

### 4. Detection and Mitigation Awareness

Covers how defenders identify and prevent the technique. Understanding detection mechanisms allows penetration testers to assess whether vulnerabilities are genuinely exploitable in monitored environments and to articulate remediation guidance in reports. Includes WAF signatures, logging indicators, and secure coding patterns.

### 5. Cross-References

Internal links to related technique files within this knowledge base, enabling testers to follow attack chains (e.g., from information disclosure to SSRF to cloud metadata access) and understand how individual findings combine into higher-impact scenarios.

### 6. References

External sources including OWASP documentation, CVE entries, research papers, conference talks, blog posts, and tool repositories that provide additional depth or original research context.

---

## Reading Paths

The following curated paths guide readers through the knowledge base in a logical sequence based on their experience level or engagement focus.

### Beginner Web Application Pentester

A foundational path covering methodology, core tooling, and the most commonly encountered vulnerability classes.

| Step | Topic | File |
|------|-------|------|
| 1 | Engagement Methodology | [Methodology and Scoping](./00-methodology/README.md) |
| 2 | Burp Suite Setup and Core Tools | [Burp Suite Fundamentals](./01-burp-suite-fundamentals/README.md) |
| 3 | Reconnaissance Techniques | [Reconnaissance](./02-reconnaissance/README.md) |
| 4 | Application Mapping | [Mapping and Analysis](./03-mapping-and-analysis/README.md) |
| 5 | Cross-Site Scripting | [Client-Side Attacks](./07-client-side-attacks/README.md) |
| 6 | SQL Injection | [Injection Attacks](./06-injection-attacks/README.md) |
| 7 | Report Writing | [Methodology and Scoping](./00-methodology/README.md) |

### API Security Focus

A targeted path for testers specializing in API assessments, covering modern application architectures and their unique attack surfaces.

| Step | Topic | File |
|------|-------|------|
| 1 | API and Modern Stack Overview | [API and Modern Stack](./09-api-and-modern-stack/README.md) |
| 2 | Authentication Mechanisms | [Authentication Attacks](./04-authentication-attacks/README.md) |
| 3 | Authorization Testing | [Authorization Attacks](./05-authorization-attacks/README.md) |
| 4 | Injection in API Contexts | [Injection Attacks](./06-injection-attacks/README.md) |
| 5 | Business Logic Flaws | [Business Logic](./10-business-logic/README.md) |

### Bug Bounty Hunter

An impact-oriented path emphasizing the vulnerability classes most commonly rewarded in bug bounty programs, with evasion techniques for hardened targets.

| Step | Topic | File |
|------|-------|------|
| 1 | Target Reconnaissance | [Reconnaissance](./02-reconnaissance/README.md) |
| 2 | Authentication Weaknesses | [Authentication Attacks](./04-authentication-attacks/README.md) |
| 3 | IDOR and Access Control | [Authorization Attacks](./05-authorization-attacks/README.md) |
| 4 | Cross-Site Scripting | [Client-Side Attacks](./07-client-side-attacks/README.md) |
| 5 | Server-Side Request Forgery | [Server-Side Attacks](./08-server-side-attacks/README.md) |
| 6 | Business Logic Flaws | [Business Logic](./10-business-logic/README.md) |
| 7 | WAF and Filter Evasion | [WAF and Filter Evasion](./13-waf-and-filter-evasion/README.md) |

### Full Engagement (End-to-End)

The comprehensive path following the natural flow of a professional web application penetration test from scoping through post-exploitation. Work through sections 00 through 14 in sequence.

| Step | Topic | File |
|------|-------|------|
| 1 | Methodology and Scoping | [Methodology and Scoping](./00-methodology/README.md) |
| 2 | Burp Suite Fundamentals | [Burp Suite Fundamentals](./01-burp-suite-fundamentals/README.md) |
| 3 | Reconnaissance | [Reconnaissance](./02-reconnaissance/README.md) |
| 4 | Mapping and Analysis | [Mapping and Analysis](./03-mapping-and-analysis/README.md) |
| 5 | Authentication Attacks | [Authentication Attacks](./04-authentication-attacks/README.md) |
| 6 | Authorization Attacks | [Authorization Attacks](./05-authorization-attacks/README.md) |
| 7 | Injection Attacks | [Injection Attacks](./06-injection-attacks/README.md) |
| 8 | Client-Side Attacks | [Client-Side Attacks](./07-client-side-attacks/README.md) |
| 9 | Server-Side Attacks | [Server-Side Attacks](./08-server-side-attacks/README.md) |
| 10 | API and Modern Stack | [API and Modern Stack](./09-api-and-modern-stack/README.md) |
| 11 | Business Logic | [Business Logic](./10-business-logic/README.md) |
| 12 | Cryptography and Tokens | [Cryptography and Tokens](./11-cryptography-and-tokens/README.md) |
| 13 | Error Handling and Info Disclosure | [Error Handling and Information Disclosure](./12-error-handling-and-info-disclosure/README.md) |
| 14 | WAF and Filter Evasion | [WAF and Filter Evasion](./13-waf-and-filter-evasion/README.md) |
| 15 | Post-Exploitation | [Post-Exploitation](./14-post-exploitation/README.md) |

### Burp Suite Mastery

A tool-centric path for testers who want to maximize their proficiency with Burp Suite Professional across all testing phases.

| Step | Topic | File |
|------|-------|------|
| 1 | Core Burp Suite Configuration | [Burp Suite Fundamentals](./01-burp-suite-fundamentals/README.md) |
| 2 | Scanning and Crawling | [Reconnaissance](./02-reconnaissance/README.md) |
| 3 | Application Mapping with Burp | [Mapping and Analysis](./03-mapping-and-analysis/README.md) |
| 4 | Intruder for Authentication Testing | [Authentication Attacks](./04-authentication-attacks/README.md) |
| 5 | Repeater for Injection Testing | [Injection Attacks](./06-injection-attacks/README.md) |
| 6 | Sequencer for Token Analysis | [Cryptography and Tokens](./11-cryptography-and-tokens/README.md) |
| 7 | Turbo Intruder Scripting | [Fuzzing Methodology](./16-fuzzing-methodology/README.md) |
| 8 | Extensions and Automation | [Code Examples](./15-code-examples/README.md) |

### AI-Augmented Testing

A cutting-edge path for testers integrating local LLMs and machine learning into their web app testing workflow.

| Step | Topic | File |
|------|-------|------|
| 1 | Fuzzing Fundamentals | [Fuzzing Methodology](./16-fuzzing-methodology/README.md) |
| 2 | Response Analysis and Triage | [Response Analysis](./16-fuzzing-methodology/response-analysis-and-triage.md) |
| 3 | Ollama-Powered Fuzzing | [Ollama Fuzzing](./16-fuzzing-methodology/ollama-fuzzing.md) |
| 4 | ML Anomaly Detection | [ML Anomaly Detection](./16-fuzzing-methodology/ml-anomaly-detection.md) |
| 5 | AI Fuzzing Pipelines | [AI Pipelines](./16-fuzzing-methodology/ai-fuzzing-tools-and-pipelines.md) |
| 6 | Wordlist Curation | [Wordlist Curation](./16-fuzzing-methodology/wordlist-curation.md) |

---

## Usage Notes

- **Authorized testing only.** All techniques documented in this knowledge base are intended for use during authorized penetration testing engagements, bug bounty programs with explicit scope definitions, or controlled lab environments. Unauthorized use against systems you do not own or have written permission to test is illegal and unethical.

- **OWASP alignment.** Technique files reference OWASP WSTG test case identifiers and Top 10 categories to support compliance-driven assessments and standardized reporting. The [OWASP Mapping Index](./OWASP_MAPPING_INDEX.md) provides a consolidated cross-reference.

- **Burp Suite integration.** Burp Suite Professional is the primary testing platform referenced throughout. Community Edition users can follow most workflows but will lack access to Scanner, certain Intruder features, and some BApp Store extensions. Alternative open-source tooling is noted where applicable.

- **Cross-references.** Internal links use relative paths from each file's location. Follow cross-references to understand how individual vulnerabilities chain together into higher-impact attack scenarios.

- **Currency.** Web application security evolves rapidly. Techniques are documented as of their last update date noted in each file. Verify payloads and tool versions against current target environments.

- **Contributions.** New technique files should follow the six-part template structure described above. Ensure OWASP mappings are accurate, Burp Suite workflows are reproducible, and cross-references link to at least two related technique files within the knowledge base.
