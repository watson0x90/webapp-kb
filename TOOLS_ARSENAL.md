# Web Application Penetration Testing — Tools Arsenal

> Consolidated quick-reference for web application security testing tools referenced throughout this knowledge base.

---

## Table of Contents

1. [Proxy & Interception](#1-proxy--interception)
2. [Scanning & Vulnerability Discovery](#2-scanning--vulnerability-discovery)
3. [Directory & Content Discovery](#3-directory--content-discovery)
4. [SQL Injection](#4-sql-injection)
5. [XSS & Client-Side](#5-xss--client-side)
6. [API Testing](#6-api-testing)
7. [Fuzzing](#7-fuzzing)
8. [Authentication & Session](#8-authentication--session)
9. [CMS & Framework-Specific](#9-cms--framework-specific)
10. [Subdomain & DNS](#10-subdomain--dns)
11. [SSL/TLS Analysis](#11-ssltls-analysis)
12. [WAF Detection & Bypass](#12-waf-detection--bypass)
13. [Wordlists & Payloads](#13-wordlists--payloads)
14. [Automation & Orchestration](#14-automation--orchestration)
15. [Burp Extensions (Essential)](#15-burp-extensions-essential)
16. [Advanced Fuzzing & AI/ML Tools](#16-advanced-fuzzing--aiml-tools)

---

## 1. Proxy & Interception

| Tool | Description | Primary Use | Platform | Link/Reference |
|------|-------------|-------------|----------|----------------|
| Burp Suite Professional | Industry-standard integrated platform for web application security testing by PortSwigger. Combines an intercepting proxy, scanner, and extensive extensibility via a rich API and BApp Store. | Intercepting proxy, active/passive scanning, manual testing | Windows, macOS, Linux | https://portswigger.net/burp |
| OWASP ZAP | Free and open-source web application security scanner maintained by the OWASP community. Provides automated scanning, API-driven testing, and a robust marketplace of add-ons for CI/CD integration. | Automated scanning, proxy interception, CI/CD integration | Windows, macOS, Linux | https://github.com/zaproxy/zaproxy |
| mitmproxy | Open-source interactive TLS-capable intercepting proxy written in Python. Supports scriptable request/response modification via inline scripts and provides a terminal UI, web UI, and library interface. | Scriptable traffic interception, protocol debugging, API analysis | Windows, macOS, Linux | https://github.com/mitmproxy/mitmproxy |
| Caido | Modern lightweight web security auditing toolkit built in Rust with a focus on speed and usability. Offers an intuitive UI, workflow automation, and plugin support for custom testing logic. | Lightweight proxy, workflow automation, modern alternative to Burp | Windows, macOS, Linux | https://caido.io/ |
| Fiddler | Web debugging proxy originally developed by Telerik, particularly strong in .NET and Windows application traffic inspection. Supports HTTPS decryption, request manipulation, and custom scripting via FiddlerScript. | HTTP/HTTPS debugging, .NET application analysis | Windows, macOS, Linux | https://www.telerik.com/fiddler |

---

## 2. Scanning & Vulnerability Discovery

| Tool | Description | Primary Use | Platform | Link/Reference |
|------|-------------|-------------|----------|----------------|
| Nuclei | Fast and customizable vulnerability scanner by ProjectDiscovery driven by YAML-based templates. Supports a massive community-maintained template library covering CVEs, misconfigurations, and exposures. | Template-based vulnerability scanning, CVE detection, misconfiguration checks | Windows, macOS, Linux | https://github.com/projectdiscovery/nuclei |
| Nikto | Open-source web server scanner that performs comprehensive tests against web servers for dangerous files, outdated software, and configuration issues. A legacy tool that remains useful for quick baseline assessments. | Web server misconfiguration scanning, outdated software detection | Windows, macOS, Linux | https://github.com/sullo/nikto |
| WhatWeb | Next-generation web scanner that identifies technologies used by websites including CMS platforms, JavaScript libraries, web servers, and embedded devices. Supports aggressive and passive scanning modes with plugin extensibility. | Technology fingerprinting, web stack identification | Windows, macOS, Linux | https://github.com/urbanadventurer/WhatWeb |
| Wappalyzer | Browser extension and API service that detects technologies on websites by analyzing page source, headers, and JavaScript variables. Categorizes detected technologies into CMS, frameworks, analytics, and more. | Browser-based technology detection, tech stack profiling | Browser extension, API | https://www.wappalyzer.com/ |
| httpx | Fast and multi-purpose HTTP toolkit by ProjectDiscovery that allows running multiple probes against targets. Supports technology detection, status codes, content length filtering, and screenshot capture. | HTTP probing, bulk host analysis, technology detection | Windows, macOS, Linux | https://github.com/projectdiscovery/httpx |
| Dalfox | Parameter analysis and XSS scanning tool written in Go with focus on automation and accuracy. Performs DOM-based, reflected, and stored XSS detection with support for blind XSS callbacks and pipeline integration. | XSS vulnerability scanning, parameter analysis, DOM analysis | Windows, macOS, Linux | https://github.com/hahwul/dalfox |

---

## 3. Directory & Content Discovery

| Tool | Description | Primary Use | Platform | Link/Reference |
|------|-------------|-------------|----------|----------------|
| ffuf | Fast web fuzzer written in Go designed for directory discovery, virtual host enumeration, and parameter fuzzing. Supports multiple wordlists, filtering by response size/code/words, and recursive scanning. | Directory brute-forcing, parameter fuzzing, virtual host discovery | Windows, macOS, Linux | https://github.com/ffuf/ffuf |
| feroxbuster | Fast, simple, and recursive content discovery tool written in Rust. Features automatic recursion, wildcard response filtering, and resume capability for interrupted scans. | Recursive directory brute-forcing, content discovery | Windows, macOS, Linux | https://github.com/epi052/feroxbuster |
| gobuster | Directory, DNS, and virtual host brute-forcing tool written in Go. Supports multiple modes including directory enumeration, DNS subdomain discovery, and S3 bucket enumeration. | Directory brute-forcing, DNS enumeration, vhost discovery | Windows, macOS, Linux | https://github.com/OJ/gobuster |
| dirsearch | Web path discovery tool written in Python with support for recursive brute-forcing and multiple wordlist formats. Provides response filtering, random user-agent rotation, and proxy support. | Directory scanning, path enumeration, web path discovery | Windows, macOS, Linux | https://github.com/maurosoria/dirsearch |

---

## 4. SQL Injection

| Tool | Description | Primary Use | Platform | Link/Reference |
|------|-------------|-------------|----------|----------------|
| sqlmap | Fully automated SQL injection detection and exploitation tool supporting a wide range of database backends. Features database fingerprinting, data extraction, file system access, and OS command execution through SQLi vectors. | Automated SQLi detection, database extraction, OS shell via SQLi | Windows, macOS, Linux | https://github.com/sqlmapproject/sqlmap |
| ghauri | Advanced SQL injection detection and exploitation tool with emphasis on WAF bypass techniques. Supports multiple injection types including error-based, boolean-based, time-based, and stacked queries with tamper script support. | SQLi with WAF bypass, advanced injection techniques | Windows, macOS, Linux | https://github.com/r0oth3x49/ghauri |
| SQLiPy | Burp Suite extension that integrates sqlmap functionality directly into the Burp workflow. Allows sending intercepted requests to sqlmap for automated SQLi testing without leaving the Burp interface. | Burp-to-sqlmap integration, in-proxy SQLi testing | Windows, macOS, Linux (Burp) | https://github.com/PortSwigger/sqli-py |
| jSQL Injection | Java-based GUI tool for automatic SQL injection detection and database exploitation. Supports 33 database engines and multiple injection strategies with an accessible graphical interface for less CLI-oriented testers. | GUI-based SQLi testing, multi-database exploitation | Windows, macOS, Linux | https://github.com/ron190/jsql-injection |

---

## 5. XSS & Client-Side

| Tool | Description | Primary Use | Platform | Link/Reference |
|------|-------------|-------------|----------|----------------|
| Dalfox | Parameter analysis and XSS scanning tool with DOM analysis capabilities, supporting reflected, stored, and DOM-based XSS discovery. Integrates with CI/CD pipelines and supports blind XSS callback servers for out-of-band detection. | XSS scanning, DOM analysis, blind XSS detection | Windows, macOS, Linux | https://github.com/hahwul/dalfox |
| XSStrike | Advanced XSS detection suite that uses fuzzy matching, context analysis, and payload generation to find cross-site scripting vulnerabilities. Analyzes the rendering context of reflected input to craft context-appropriate payloads. | Context-aware XSS detection, intelligent payload generation | Windows, macOS, Linux | https://github.com/s0md3v/XSStrike |
| DOM Invader | Built-in Burp Suite browser extension for testing DOM-based XSS vulnerabilities. Automatically identifies sources and sinks in JavaScript code, tracks taint flow, and highlights exploitable DOM manipulation patterns. | DOM XSS testing, source-sink analysis, taint tracking | Windows, macOS, Linux (Burp) | https://portswigger.net/burp/documentation/desktop/tools/dom-invader |
| kxss | Fast tool for checking which parameters in a URL reflect user input without proper encoding. Designed for pipeline use to quickly identify potentially vulnerable reflection points across many URLs. | Reflection detection, XSS pre-screening at scale | Windows, macOS, Linux | https://github.com/Emoe/kxss |

---

## 6. API Testing

| Tool | Description | Primary Use | Platform | Link/Reference |
|------|-------------|-------------|----------|----------------|
| Postman | Comprehensive API development and testing platform with support for REST, GraphQL, WebSocket, and gRPC protocols. Provides collection-based test organization, environment variables, pre-request scripts, and automated test assertions. | API development, manual testing, automated test suites | Windows, macOS, Linux | https://www.postman.com/ |
| Arjun | HTTP parameter discovery tool that finds hidden or undocumented query and body parameters in web applications. Uses heuristic-based analysis and supports JSON, XML, and form-encoded parameter formats. | Hidden parameter discovery, attack surface expansion | Windows, macOS, Linux | https://github.com/s0md3v/Arjun |
| graphql-cop | Security auditor for GraphQL endpoints that tests for common misconfigurations and vulnerabilities. Checks for introspection enabled, field suggestions, query depth limits, batching attacks, and authorization bypass patterns. | GraphQL security auditing, misconfiguration detection | Windows, macOS, Linux | https://github.com/dolevf/graphql-cop |
| InQL | Burp Suite extension for advanced GraphQL testing that parses introspection queries and generates attack payloads. Provides schema visualization, query generation, and scanner integration for comprehensive GraphQL security testing. | GraphQL introspection analysis, Burp-integrated GraphQL testing | Windows, macOS, Linux (Burp) | https://github.com/doyensec/inern |
| kiterunner | Context-aware API endpoint discovery tool that uses compiled wordlists of real-world API routes. Sends requests with appropriate HTTP methods and parameters rather than simple GET requests, improving discovery accuracy. | API endpoint discovery, route brute-forcing | Windows, macOS, Linux | https://github.com/assetnote/kiterunner |
| Hoppscotch | Open-source API development ecosystem providing REST, GraphQL, WebSocket, and real-time testing capabilities. Offers a lightweight browser-based interface with collection management, environments, and team collaboration. | Open-source API testing, browser-based API development | Browser, Self-hosted | https://github.com/hoppscotch/hoppscotch |

---

## 7. Fuzzing

| Tool | Description | Primary Use | Platform | Link/Reference |
|------|-------------|-------------|----------|----------------|
| ffuf | Versatile web fuzzer written in Go supporting directory discovery, parameter fuzzing, virtual host brute-forcing, and POST data fuzzing. Configurable matchers and filters allow precise result tuning across diverse fuzzing scenarios. | Multi-purpose web fuzzing, directory and parameter brute-forcing | Windows, macOS, Linux | https://github.com/ffuf/ffuf |
| wfuzz | Python-based web application fuzzer that supports payloads, encoders, and result filtering. Enables modular fuzzing with multiple injection points, iterators for combining payloads, and output formatting for integration with other tools. | Filter-based web fuzzing, payload encoding, multi-point injection | Windows, macOS, Linux | https://github.com/xmendez/wfuzz |
| Turbo Intruder | Burp Suite extension for high-speed, Python-scriptable HTTP request sending. Leverages HTTP pipelining and connection pooling to achieve extremely high request rates, ideal for race conditions and complex attack scenarios. | High-speed fuzzing, race condition testing, custom attack logic | Windows, macOS, Linux (Burp) | https://github.com/PortSwigger/turbo-intruder |
| Param Miner | Burp Suite extension that discovers hidden, unlinked parameters and headers in web applications. Uses techniques such as response diffing and cache-based discovery to reveal parameters that influence application behavior. | Hidden parameter/header discovery, cache poisoning detection | Windows, macOS, Linux (Burp) | https://github.com/PortSwigger/param-miner |
| Intruder | Built-in Burp Suite tool for automated customized attacks against web applications. Supports sniper, battering ram, pitchfork, and cluster bomb attack types with configurable payloads and grep-based result extraction. | Automated attack generation, payload-based testing | Windows, macOS, Linux (Burp) | https://portswigger.net/burp/documentation/desktop/tools/intruder |

---

## 8. Authentication & Session

| Tool | Description | Primary Use | Platform | Link/Reference |
|------|-------------|-------------|----------|----------------|
| Hydra | Fast and flexible online password brute-forcing tool supporting over 50 protocols including HTTP forms, SSH, FTP, and database services. Supports parallelized attacks with configurable thread counts and resume capability. | Network login brute-forcing, credential testing | Windows, macOS, Linux | https://github.com/vanhauser-thc/thc-hydra |
| Patator | Multi-purpose brute-forcing tool with a modular design that supports many protocols and services. Provides detailed logging, flexible result filtering, and granular control over attack parameters and timing. | Modular brute-forcing, multi-protocol credential attacks | Windows, macOS, Linux | https://github.com/lanjelot/patator |
| jwt_tool | Comprehensive toolkit for testing, tampering, and cracking JSON Web Tokens. Supports algorithm confusion attacks, key brute-forcing, claim injection, and automated scanning for common JWT implementation flaws. | JWT security testing, algorithm attacks, token manipulation | Windows, macOS, Linux | https://github.com/ticarpi/jwt_tool |
| oauth2-attacker | Security testing tool focused on OAuth 2.0 and OpenID Connect implementations. Tests for common OAuth vulnerabilities including authorization code interception, redirect URI manipulation, and scope abuse. | OAuth/OIDC flow testing, authorization bypass detection | Windows, macOS, Linux | https://github.com/ASTTeam/oauth2-attacker |
| Autorize | Burp Suite extension that performs automatic authorization enforcement testing. Replays requests with low-privileged and unauthenticated session cookies to detect broken access control and privilege escalation flaws. | Automatic authorization testing, IDOR detection | Windows, macOS, Linux (Burp) | https://github.com/PortSwigger/autorize |
| AuthMatrix | Burp Suite extension that provides matrix-based authorization testing across multiple user roles. Enables systematic verification of access control policies by mapping roles against endpoints in a visual matrix. | Role-based access control testing, authorization matrix validation | Windows, macOS, Linux (Burp) | https://github.com/SecurityInnovation/AuthMatrix |

---

## 9. CMS & Framework-Specific

| Tool | Description | Primary Use | Platform | Link/Reference |
|------|-------------|-------------|----------|----------------|
| WPScan | WordPress security scanner that enumerates plugins, themes, users, and known vulnerabilities using the WPVulnDB API. Supports password brute-forcing, version detection, and identification of configuration weaknesses. | WordPress vulnerability scanning, plugin/theme enumeration | Windows, macOS, Linux | https://github.com/wpscanteam/wpscan |
| CMSeek | Multi-CMS detection and exploitation suite supporting over 180 content management systems. Performs CMS identification, version detection, user enumeration, and known vulnerability checking across diverse platforms. | Multi-CMS detection, version fingerprinting, vulnerability checks | Windows, macOS, Linux | https://github.com/Tuhinshubhra/CMSeeK |
| Droopescan | Plugin-based scanner for identifying vulnerabilities in Drupal, SilverStripe, and WordPress installations. Enumerates versions, plugins, themes, and interesting URLs with support for multi-target scanning. | Drupal/SilverStripe/WordPress scanning, plugin enumeration | Windows, macOS, Linux | https://github.com/SamJoan/droopescan |
| JoomScan | OWASP project dedicated to Joomla CMS vulnerability scanning and security assessment. Detects known vulnerabilities, misconfigurations, admin pages, and enumerates components with version detection. | Joomla vulnerability scanning, component enumeration | Windows, macOS, Linux | https://github.com/OWASP/joomscan |
| drupwn | Drupal-specific enumeration and exploitation tool supporting user enumeration, module detection, and known CVE exploitation. Operates in enumeration and exploitation modes for comprehensive Drupal security assessment. | Drupal enumeration, module detection, CVE exploitation | Windows, macOS, Linux | https://github.com/immunIT/drupwn |

---

## 10. Subdomain & DNS

| Tool | Description | Primary Use | Platform | Link/Reference |
|------|-------------|-------------|----------|----------------|
| Subfinder | Fast passive subdomain enumeration tool by ProjectDiscovery that aggregates results from multiple sources including certificate transparency logs, search engines, and DNS datasets. Supports API key integration for expanded coverage. | Passive subdomain discovery, multi-source enumeration | Windows, macOS, Linux | https://github.com/projectdiscovery/subfinder |
| Amass | In-depth attack surface mapping and asset discovery tool by OWASP that performs DNS enumeration, scraping, and network mapping. Combines passive and active techniques with graph-based relationship tracking across discovered assets. | Comprehensive attack surface mapping, DNS enumeration | Windows, macOS, Linux | https://github.com/owasp-amass/amass |
| dnsrecon | DNS enumeration tool that performs standard record enumeration, zone transfers, reverse lookups, and brute-force discovery. Supports SRV record enumeration, cache snooping, and Google dork-based discovery. | DNS record enumeration, zone transfer testing | Windows, macOS, Linux | https://github.com/darkoperator/dnsrecon |
| massdns | High-performance DNS stub resolver designed for bulk lookups and reconnaissance. Capable of resolving millions of domains per hour using a list of public resolvers, ideal for large-scale subdomain validation. | High-speed DNS resolution, bulk domain validation | Windows, macOS, Linux | https://github.com/blechschmidt/massdns |
| puredns | Fast domain resolver and brute-forcing tool that uses massdns under the hood with wildcard detection and filtering. Provides accurate subdomain brute-forcing by eliminating false positives from wildcard DNS responses. | Domain brute-forcing, wildcard filtering, subdomain validation | Windows, macOS, Linux | https://github.com/d3mondev/puredns |
| alterx | Fast subdomain wordlist generator that creates permutations and alterations of known subdomains. Uses pattern-based generation to produce targeted wordlists for discovering related subdomains from existing discoveries. | Subdomain wordlist generation, permutation-based discovery | Windows, macOS, Linux | https://github.com/projectdiscovery/alterx |

---

## 11. SSL/TLS Analysis

| Tool | Description | Primary Use | Platform | Link/Reference |
|------|-------------|-------------|----------|----------------|
| testssl.sh | Comprehensive command-line TLS/SSL testing tool that checks servers for protocol support, cipher suites, vulnerabilities, and certificate issues. Tests for Heartbleed, ROBOT, DROWN, BEAST, and numerous other TLS attack vectors. | Comprehensive TLS configuration testing, vulnerability detection | macOS, Linux | https://github.com/drwetter/testssl.sh |
| sslyze | Fast and full-featured Python-based SSL/TLS server scanning library and CLI tool. Supports concurrent scanning, certificate chain validation, and programmatic integration via Python API for automated testing pipelines. | SSL/TLS scanning, certificate validation, CI/CD integration | Windows, macOS, Linux | https://github.com/nabla-c0d3/sslyze |
| sslscan | SSL/TLS cipher suite enumeration tool that queries servers to determine supported ciphers, protocols, and certificate details. Provides color-coded output highlighting weak ciphers and deprecated protocol versions. | Cipher enumeration, protocol version detection | Windows, macOS, Linux | https://github.com/rbsec/sslscan |
| TLS-Scanner | Research-grade TLS analysis tool developed by TU Darmstadt that performs thorough TLS implementation testing. Evaluates server and client TLS stacks for implementation flaws, non-standard behaviors, and vulnerability to known attacks. | TLS implementation analysis, research-grade protocol testing | Windows, macOS, Linux | https://github.com/tls-attacker/TLS-Scanner |

---

## 12. WAF Detection & Bypass

| Tool | Description | Primary Use | Platform | Link/Reference |
|------|-------------|-------------|----------|----------------|
| wafw00f | Web Application Firewall detection tool that identifies and fingerprints WAF products protecting a target. Supports detection of over 150 WAF products by analyzing HTTP response patterns, headers, and error pages. | WAF fingerprinting, WAF product identification | Windows, macOS, Linux | https://github.com/EnableSecurity/wafw00f |
| bypass-firewalls-by-DNS-history | Tool that discovers origin server IP addresses behind CDN/WAF services by analyzing historical DNS records. Queries multiple DNS history sources to find pre-WAF IP addresses that may still accept direct connections. | Origin IP discovery, CDN/WAF bypass via DNS history | Windows, macOS, Linux | https://github.com/vincentcox/bypass-firewalls-by-DNS-history |
| w3af | Open-source web application attack and audit framework that combines vulnerability scanning with exploitation capabilities. Features a plugin architecture covering discovery, audit, attack, and evasion phases with support for WAF bypass techniques. | Web application scanning, WAF-aware vulnerability testing | Windows, macOS, Linux | https://github.com/andresriancho/w3af |
| SQLMap tamper scripts | Collection of payload transformation scripts built into sqlmap that modify injection payloads to evade WAF detection. Includes encoders, case manipulation, comment injection, and protocol-level obfuscation techniques. | WAF bypass for SQL injection, payload obfuscation | Windows, macOS, Linux | https://github.com/sqlmapproject/sqlmap/tree/master/tamper |

---

## 13. Wordlists & Payloads

| Tool | Description | Primary Use | Platform | Link/Reference |
|------|-------------|-------------|----------|----------------|
| SecLists | Comprehensive collection of security testing wordlists maintained by Daniel Miessler covering usernames, passwords, URLs, fuzzing strings, and sensitive data patterns. The de facto standard wordlist collection for web application penetration testing. | Wordlists for discovery, fuzzing, credential testing | Cross-platform | https://github.com/danielmiessler/SecLists |
| PayloadsAllTheThings | Community-maintained repository of attack payloads and bypass techniques organized by vulnerability class. Covers SQL injection, XSS, SSRF, XXE, and dozens of other attack categories with ready-to-use payloads and methodology notes. | Payload reference, bypass technique documentation | Cross-platform | https://github.com/swisskyrepo/PayloadsAllTheThings |
| FuzzDB | Dictionary of attack patterns, predictable resource locations, and response analysis strings for application security testing. Provides categorized wordlists for fault injection, discovery, and response identification. | Attack pattern dictionaries, fault injection wordlists | Cross-platform | https://github.com/fuzzdb-project/fuzzdb |
| Assetnote Wordlists | Continuously updated wordlists derived from real-world internet-wide scanning data by Assetnote. Generated from actual technology-specific routes and paths observed in production environments for higher discovery accuracy. | Real-world derived wordlists, technology-specific path lists | Cross-platform | https://wordlists.assetnote.io/ |
| OneListForAll | Combined and deduplicated content discovery wordlist aggregating entries from multiple popular wordlist sources. Designed as a single comprehensive list that reduces the need to run multiple separate wordlists during engagements. | Combined content discovery, single-list scanning | Cross-platform | https://github.com/six2dez/OneListForAll |

---

## 14. Automation & Orchestration

| Tool | Description | Primary Use | Platform | Link/Reference |
|------|-------------|-------------|----------|----------------|
| Axiom | Dynamic infrastructure framework for distributing scanning workloads across cloud instances. Enables spinning up fleets of scan nodes on demand, distributing targets, and collecting results for massively parallel reconnaissance. | Distributed scanning, cloud-based parallel reconnaissance | macOS, Linux | https://github.com/pry0cc/axiom |
| Interlace | Multi-threaded tool for automating execution of command-line tools across multiple targets. Takes a list of targets and a command template, distributing execution across configurable threads with output organization. | Parallel command execution, multi-target automation | Windows, macOS, Linux | https://github.com/codingo/Interlace |
| notify | Notification tool by ProjectDiscovery that streams output from any tool to multiple notification platforms. Supports Slack, Discord, Telegram, email, and webhook notifications for real-time monitoring of scan results. | Scan result notifications, multi-platform alerting | Windows, macOS, Linux | https://github.com/projectdiscovery/notify |
| reconftw | Automated reconnaissance framework that orchestrates multiple tools into a complete recon workflow. Chains subdomain enumeration, port scanning, vulnerability detection, and screenshot capture into a single automated pipeline. | Automated recon pipeline, full-workflow orchestration | macOS, Linux | https://github.com/six2dez/reconftw |
| BChecks | Burp Suite custom scan check definitions written in a simple domain-specific language. Enables creation of custom passive and active scan checks without Java development, extending Burp Scanner with organization-specific detection logic. | Custom Burp scan checks, organization-specific detection rules | Windows, macOS, Linux (Burp) | https://portswigger.net/burp/documentation/scanner/bchecks |

---

## 15. Burp Extensions (Essential)

| Tool | Description | Primary Use | Platform | Link/Reference |
|------|-------------|-------------|----------|----------------|
| Logger++ | Enhanced logging extension that captures and displays all HTTP requests and responses processed by Burp Suite. Supports advanced filtering, color-coded highlighting, regex-based search, and export to CSV or Elasticsearch for analysis. | Enhanced request/response logging, traffic analysis | Windows, macOS, Linux (Burp) | https://github.com/PortSwigger/logger-plus-plus |
| Autorize | Automatic authorization enforcement testing extension that replays requests with different session contexts. Detects broken access control by comparing responses between privileged, low-privileged, and unauthenticated sessions. | Automatic authorization testing, privilege escalation detection | Windows, macOS, Linux (Burp) | https://github.com/PortSwigger/autorize |
| Param Miner | Extension that discovers hidden parameters, headers, and cookies that influence server-side behavior. Uses response diffing and cache-based techniques to reveal unlinked parameters that can lead to cache poisoning or hidden functionality. | Hidden parameter discovery, cache poisoning detection | Windows, macOS, Linux (Burp) | https://github.com/PortSwigger/param-miner |
| Turbo Intruder | High-speed HTTP request engine scriptable in Python for advanced attack scenarios. Leverages HTTP/2, connection pooling, and single-packet attacks for race condition testing, credential stuffing, and parameter brute-forcing at extreme speeds. | High-speed attacks, race conditions, custom Python-scripted fuzzing | Windows, macOS, Linux (Burp) | https://github.com/PortSwigger/turbo-intruder |
| Hackvertor | Tag-based encoding and conversion extension that allows dynamic payload transformation within Burp requests. Supports nested encoding chains, custom tags, and automatic encoding/decoding for complex injection scenarios. | Dynamic payload encoding, tag-based conversion | Windows, macOS, Linux (Burp) | https://github.com/PortSwigger/hackvertor |
| AuthMatrix | Role-based access control testing extension that organizes requests and user roles in a matrix layout. Enables systematic testing of every endpoint against every role to ensure consistent authorization enforcement across the application. | Matrix-based role authorization testing, access control validation | Windows, macOS, Linux (Burp) | https://github.com/SecurityInnovation/AuthMatrix |
| JSON Beautifier | Extension that automatically formats and syntax-highlights JSON content in Burp Suite message editors. Improves readability of JSON request and response bodies during manual testing and analysis of API-heavy applications. | JSON formatting, response readability improvement | Windows, macOS, Linux (Burp) | https://github.com/PortSwigger/json-beautifier |
| ActiveScan++ | Extension that enhances Burp Suite's active scanner with additional scan checks for edge-case vulnerabilities. Detects issues such as cache poisoning, DNS rebinding, host header injection, and input transformation flaws. | Enhanced active scanning, edge-case vulnerability detection | Windows, macOS, Linux (Burp) | https://github.com/PortSwigger/active-scan-plus-plus |
| Collaborator Everywhere | Extension that automatically injects Burp Collaborator payloads into various request headers and parameters. Identifies out-of-band interaction vulnerabilities including blind SSRF, blind XSS, and email header injection across all proxied traffic. | Out-of-band interaction detection, blind vulnerability discovery | Windows, macOS, Linux (Burp) | https://github.com/PortSwigger/collaborator-everywhere |
| JWT Editor | Extension for viewing, editing, and attacking JSON Web Tokens directly within Burp Suite message editors. Supports key management, algorithm manipulation, signature stripping, and common JWT attack techniques integrated into the testing workflow. | JWT manipulation, algorithm attacks, token editing | Windows, macOS, Linux (Burp) | https://github.com/PortSwigger/jwt-editor |
| HTTP Request Smuggler | Extension for detecting and exploiting HTTP request smuggling (desync) vulnerabilities. Supports CL.TE, TE.CL, and TE.TE smuggling detection with automated payload generation and connection-level testing. | Request smuggling detection, HTTP desync attack testing | Windows, macOS, Linux (Burp) | https://github.com/PortSwigger/http-request-smuggler |

---

## 16. Advanced Fuzzing & AI/ML Tools

| Tool | Description | Primary Use | Platform | Link/Reference |
|------|-------------|-------------|----------|----------------|
| Radamsa | General-purpose fuzzer that generates test cases by mutating well-formed input samples. Produces a high volume of malformed variants using mutation strategies including bit flips, block insertion, repetition, and format-specific corruption. | Input mutation, protocol fuzzing, file format testing | macOS, Linux | https://gitlab.com/akihe/radamsa |
| Boofuzz | Network protocol fuzzing framework and successor to Sulley, providing capabilities for protocol-aware generation-based fuzzing. Supports defining protocol grammars, session management, crash detection, and test case logging. | Protocol fuzzing, session-based generation fuzzing | Windows, macOS, Linux | https://github.com/jtpereyda/boofuzz |
| Schemathesis | Property-based API testing tool that generates test cases from OpenAPI and GraphQL schemas. Automatically discovers edge cases, validates response conformance, and chains API operations for stateful testing. | Schema-driven API fuzzing, specification conformance testing | Windows, macOS, Linux | https://github.com/schemathesis/schemathesis |
| RESTler | Stateful REST API fuzzing tool from Microsoft Research that infers producer-consumer dependencies from API specifications. Generates request sequences that test deep API logic by automatically chaining dependent operations. | Stateful API fuzzing, dependency-driven test generation | Windows, macOS, Linux | https://github.com/microsoft/restler-fuzzer |
| Ollama | Local LLM inference engine for running open-source language models (Mistral, Llama, Phi) on commodity hardware. In fuzzing contexts, generates context-aware payloads, classifies responses, and provides natural-language triage of anomalies. | Local LLM inference, AI-powered payload generation, response classification | Windows, macOS, Linux | https://ollama.com/ |
| scikit-learn | Machine learning library providing classification, regression, and clustering algorithms. Used in fuzzing pipelines for response anomaly detection via Isolation Forest, DBSCAN clustering, and feature extraction from HTTP response data. | ML-based anomaly detection, response clustering, feature extraction | Windows, macOS, Linux | https://scikit-learn.org/ |
| CeWL | Custom wordlist generator that spiders a target website and extracts unique words for use as fuzzing input or password candidates. Supports depth-limited crawling, metadata extraction, and minimum word length filtering. | Target-specific wordlist generation, content-based dictionary building | Windows, macOS, Linux | https://github.com/digininja/CeWL |
| FuzzDB | Comprehensive collection of attack patterns, predictable resource locations, and regex patterns organized for web application fuzzing. Provides categorized payloads for injection, path traversal, authentication bypass, and more. | Curated attack pattern library, fuzzing payload reference | N/A (wordlists) | https://github.com/fuzzdb-project/fuzzdb |

---

## Quick Reference: Common Web App Pentest Workflow

The following illustrates a typical tool chain progression during a web application penetration test:

```
Recon                Content Discovery        Vulnerability Scanning       Exploitation
-----                -----------------        ----------------------       ------------
Subfinder     --->   ffuf              --->   Nuclei              --->    sqlmap
httpx                feroxbuster              Burp Scanner                Dalfox
                                                                         Turbo Intruder

  |                    |                        |                           |
  v                    v                        v                           v

Fingerprint          Proxy Setup              Auth Testing                Fuzz & Validate
-----------          -----------              ------------                ---------------
WhatWeb       --->   Burp Suite        --->   Autorize             --->  Turbo Intruder
Wappalyzer           (intercept all)          jwt_tool                    Param Miner
                                              AuthMatrix
```

**Typical Phase Sequence:**

1. **Recon** -- Subfinder, httpx to discover live targets and subdomains
2. **Fingerprint** -- WhatWeb, Wappalyzer to identify technology stacks and frameworks
3. **Content Discovery** -- ffuf, feroxbuster to enumerate directories, files, and hidden endpoints
4. **Proxy** -- Burp Suite configured as intercepting proxy for all subsequent testing
5. **Scan** -- Nuclei templates and Burp Scanner for automated vulnerability detection
6. **Test Auth** -- Autorize and jwt_tool to validate authorization and session security
7. **Inject** -- sqlmap for SQL injection, Dalfox for XSS across discovered parameters
8. **Fuzz** -- Turbo Intruder for race conditions and edge cases, Param Miner for hidden parameters
9. **Report** -- Compile findings with evidence from Burp Suite project and Logger++ exports

---

**Disclaimer:** All tools listed in this arsenal are intended for use in authorized security testing engagements only. Unauthorized access to computer systems is illegal. Always obtain proper written authorization before conducting any security testing activities. The authors of this knowledge base assume no liability for misuse of any tools or techniques described herein.
