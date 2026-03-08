# Passive Reconnaissance

> **OWASP Mapping:** WSTG-INFO-01 — Conduct Search Engine Discovery Reconnaissance for Information Leakage
> **OWASP Top 10:** N/A (Information Gathering Phase)
> **CWE:** CWE-200 (Exposure of Sensitive Information)
> **Detection Risk:** Low
> **Impact Risk:** Low

---

## Strategic Overview

Passive reconnaissance is the first phase of any web application penetration test. It involves gathering intelligence about the target without directly interacting with its infrastructure. Since no packets are sent to the target, this phase carries virtually zero detection risk, making it ideal for scoping and initial target profiling.

In real-world engagements, passive recon frequently yields leaked credentials, forgotten subdomains, internal infrastructure details, and technology stack information that directly informs later attack vectors. Many critical vulnerabilities are discovered through exposed source code, misconfigured cloud storage, or credentials committed to public repositories.

Passive reconnaissance should be performed before any active scanning or proxy-based testing begins.

## Technical Deep-Dive

### WHOIS and Registration Data

Query domain registration details for organizational context, registrar information, name servers, and associated email addresses.

```bash
# Standard WHOIS lookup
whois target.com

# Reverse WHOIS to find domains registered by the same organization
# Use DomainTools, WhoisXML API, or similar services

# Check for related domains via registrant email or organization
amass intel -whois -d target.com
```

Key data points: registrant organization, admin/tech emails, name servers (reveal hosting provider), registration/expiration dates, DNS provider.

### DNS Records Enumeration

Passive DNS lookups reveal infrastructure layout without querying the target's DNS servers directly.

```bash
# Query public DNS resolvers for all record types
dig target.com ANY @8.8.8.8
dig target.com MX @1.1.1.1
dig target.com TXT @8.8.8.8
dig target.com NS @1.1.1.1

# SPF records often reveal internal mail infrastructure
dig target.com TXT | grep "v=spf1"

# DMARC records
dig _dmarc.target.com TXT

# Check for DNSSEC
dig target.com DNSKEY
```

SPF records (`v=spf1 include:_spf.google.com include:amazonses.com`) reveal email and cloud service providers. TXT records may contain verification strings for SaaS platforms, exposing the technology ecosystem.

### Certificate Transparency Logs

Certificate Transparency (CT) logs are a goldmine for subdomain discovery and organizational mapping.

```bash
# Query crt.sh for all certificates issued to a domain
curl -s "https://crt.sh/?q=%25.target.com&output=json" | jq -r '.[].name_value' | sort -u

# Filter for unique subdomains
curl -s "https://crt.sh/?q=%25.target.com&output=json" | \
  jq -r '.[].name_value' | sed 's/\*\.//g' | sort -u

# Check Censys certificates API
censys search "parsed.subject.common_name: target.com" --index certificates
```

CT logs often reveal internal application names, staging environments, and development subdomains that may not be publicly linked.

### Search Engine Dorking

Google dorking is highly effective for discovering exposed files, login panels, error messages, and indexed sensitive data.

```
# Core web app dorks
site:target.com filetype:pdf
site:target.com filetype:xlsx OR filetype:csv
site:target.com filetype:sql OR filetype:bak
site:target.com filetype:log
site:target.com filetype:env OR filetype:config
site:target.com inurl:admin OR inurl:login OR inurl:dashboard
site:target.com inurl:api OR inurl:swagger OR inurl:graphql
site:target.com intitle:"index of"
site:target.com ext:php inurl:?id=
site:target.com inurl:wp-content OR inurl:wp-admin

# Error and debug pages
site:target.com "error" OR "exception" OR "stack trace"
site:target.com "sql syntax" OR "mysql_fetch"
site:target.com intitle:"phpinfo()"

# Exposed configuration
site:target.com filetype:xml inurl:web.config
site:target.com filetype:json inurl:package.json
```

Use multiple search engines (Google, Bing, DuckDuckGo, Yandex) as each may index different content.

### Shodan, Censys, and Fofa

Internet-wide scan databases provide infrastructure intelligence without touching the target.

```bash
# Shodan queries for web infrastructure
shodan search "hostname:target.com"
shodan search "ssl.cert.subject.cn:target.com"
shodan search "http.title:target" org:"Target Corp"

# Shodan CLI for specific host
shodan host 203.0.113.50

# Censys host search
censys search "services.http.response.headers.server: nginx" and "dns.names: target.com"

# Fofa queries (via web interface)
# domain="target.com"
# host="target.com" && port="443"
```

These platforms reveal open ports, SSL/TLS configurations, HTTP headers, server software versions, and historical changes to the target's internet-facing infrastructure.

### Wayback Machine and Web Archives

Historical snapshots reveal removed endpoints, deprecated APIs, old parameters, and previously exposed sensitive content.

```bash
# Fetch all archived URLs for a domain
curl -s "https://web.archive.org/cdx/search/cdx?url=target.com/*&output=json&fl=original&collapse=urlkey" | \
  jq -r '.[][]' | sort -u > wayback_urls.txt

# Use waybackurls tool
waybackurls target.com > wayback_urls.txt

# Extract unique parameters
cat wayback_urls.txt | grep "?" | unfurl keys | sort -u

# Find interesting file extensions
cat wayback_urls.txt | grep -iE "\.(php|asp|aspx|jsp|json|xml|config|env|bak|sql|log)(\?|$)"

# GAU (GetAllUrls) combines multiple sources
gau target.com --subs --o gau_urls.txt
```

Historical endpoints often remain functional even after being removed from the current site navigation.

### GitHub and GitLab Dorking

Source code repositories frequently contain hardcoded credentials, API keys, internal URLs, and configuration files.

```
# GitHub search queries
"target.com" password OR secret OR api_key OR token
"target.com" filename:.env
"target.com" filename:config.json
org:targetorg filename:.npmrc
org:targetorg "AWS_ACCESS_KEY"
org:targetorg "PRIVATE KEY"
org:targetorg extension:sql "INSERT INTO"
org:targetorg extension:pem
"target.com" "jdbc:" OR "mongodb://" OR "redis://"
```

```bash
# Automated GitHub dorking
trufflehog github --org=targetorg --only-verified

# GitDorker for comprehensive searches
python3 GitDorker.py -t <github_token> -org targetorg -d dorks/alldorks.txt

# gitleaks for secret scanning
gitleaks detect --source=https://github.com/targetorg/repo --report-path=results.json
```

### Social Media and Job Listings

Job postings reveal technology stacks, internal tools, and infrastructure details.

- **LinkedIn**: Search for current employees with titles like "DevOps Engineer," "SRE," "Backend Developer" to identify technologies
- **Job boards**: Postings mentioning specific frameworks (React, Django, .NET), databases (PostgreSQL, MongoDB), and infrastructure (AWS, Kubernetes)
- **Stack Overflow**: Employees asking questions may reveal internal architecture
- **Conference talks**: Engineers presenting about their stack

### Passive DNS and DNS History

Passive DNS databases record historical DNS resolutions, revealing infrastructure changes and previously used IPs.

```bash
# SecurityTrails API
curl -s "https://api.securitytrails.com/v1/domain/target.com/subdomains" \
  -H "APIKEY: YOUR_KEY" | jq '.subdomains[]'

# VirusTotal passive DNS
curl -s "https://www.virustotal.com/api/v3/domains/target.com/subdomains" \
  -H "x-apikey: YOUR_KEY"

# DNSDumpster (web-based, also has API)
# https://dnsdumpster.com
```

### Tools Summary

| Tool | Purpose | Command |
|------|---------|---------|
| theHarvester | Email, subdomain, URL collection | `theHarvester -d target.com -b all` |
| Maltego | Visual relationship mapping | GUI-based transforms |
| Shodan CLI | Internet-wide scan database | `shodan search hostname:target.com` |
| amass | Comprehensive OSINT enumeration | `amass enum -passive -d target.com` |
| waybackurls | Wayback Machine URL extraction | `waybackurls target.com` |
| gau | Multi-source URL aggregation | `gau target.com` |
| trufflehog | Git secret scanning | `trufflehog github --org=targetorg` |

### Burp Suite

Passive reconnaissance is performed before any proxy-based testing begins. Results feed into Burp scope configuration:

- Add discovered subdomains to Target Scope
- Import discovered URLs into the Target sitemap for later spidering
- Use discovered technology information to select appropriate scan configurations

## Detection & Mitigation Awareness

Passive reconnaissance generates no alerts on the target's infrastructure since all queries go to third-party services. Defenders cannot detect this phase.

However, organizations can reduce their passive recon attack surface by:

- Removing sensitive files from search engine indexes (robots.txt, noindex meta tags)
- Using privacy-protected WHOIS registration
- Monitoring GitHub/GitLab for credential leaks (GitGuardian, GitHub Secret Scanning)
- Regularly auditing CT logs for unauthorized certificate issuance
- Removing or restricting historical content from web archives (robots.txt exclusions)
- Sanitizing job postings to avoid revealing internal technology details

Testers should document all passive findings thoroughly, as they often provide the highest-value intelligence with zero risk of detection.

## Cross-References

- [Attack Surface Identification](../03-mapping-and-analysis/attack-surface-identification.md)
- [Subdomain Enumeration](subdomain-enumeration.md)
- [Technology Fingerprinting](technology-fingerprinting.md)
- [Content Discovery](content-discovery.md)

## References

- [OWASP WSTG: Conduct Search Engine Discovery](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/01-Conduct_Search_Engine_Discovery_Reconnaissance_for_Information_Leakage)
- [Google Hacking Database (GHDB)](https://www.exploit-db.com/google-hacking-database)
- [Certificate Transparency - crt.sh](https://crt.sh/)
- [Shodan Search Engine](https://www.shodan.io/)
- [theHarvester GitHub](https://github.com/laramies/theHarvester)
- [Wayback Machine CDX API](https://github.com/internetarchive/wayback/tree/master/wayback-cdx-server)
- [TruffleHog](https://github.com/trufflesecurity/trufflehog)
