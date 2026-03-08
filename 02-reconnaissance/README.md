← [Previous Section](../01-burp-suite-fundamentals/README.md) | Section 02 — Reconnaissance | [Next Section](../03-mapping-and-analysis/README.md) →

---

# Section 02 — Reconnaissance

> **OWASP Testing Guide Reference:** WSTG-INFO (Information Gathering)

## Table of Contents

| Topic | File | OWASP WSTG ID | Detection Risk | Impact Risk | Description |
|-------|------|---------------|----------------|-------------|-------------|
| Passive Reconnaissance | [passive-recon.md](./passive-recon.md) | WSTG-INFO-01 | Low | Low | OSINT, certificate transparency, DNS records, Shodan/Censys |
| Active Reconnaissance | [active-recon.md](./active-recon.md) | WSTG-INFO-04 | Medium | Low | Port scanning, service identification, banner grabbing |
| Technology Fingerprinting | [technology-fingerprinting.md](./technology-fingerprinting.md) | WSTG-INFO-08 | Low | Low | Stack identification, CMS detection, WAF detection |
| Content Discovery | [content-discovery.md](./content-discovery.md) | WSTG-INFO-04 | High | Low | Directory brute-forcing, wordlists, recursive discovery |
| JavaScript Analysis | [javascript-analysis.md](./javascript-analysis.md) | WSTG-INFO-05 | Low | Low | JS file mining, endpoint extraction, secret detection, source maps |
| Subdomain Enumeration | [subdomain-enumeration.md](./subdomain-enumeration.md) | WSTG-INFO-03 | Low | Low | Subdomain discovery, virtual host enumeration, DNS zone transfers |

## Section Overview

Information gathering techniques for web application targets, from passive OSINT through active service enumeration, providing the foundation for attack surface mapping.
