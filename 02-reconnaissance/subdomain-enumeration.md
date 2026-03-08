# Subdomain Enumeration

> **OWASP Mapping:** WSTG-INFO-03 — Review Webserver Metafiles for Information Leakage
> **OWASP Top 10:** A05:2021 Security Misconfiguration
> **CWE:** CWE-200 (Exposure of Sensitive Information)
> **Detection Risk:** Low
> **Impact Risk:** Low

---

## Strategic Overview

Subdomain enumeration expands the attack surface beyond the primary domain by discovering additional hosts that belong to the target organization. Subdomains frequently host development environments, staging servers, internal tools, legacy applications, and administrative interfaces that receive less security attention than the main website.

Subdomain enumeration is one of the most impactful reconnaissance activities because forgotten or poorly maintained subdomains are among the easiest targets to exploit. Subdomain takeover vulnerabilities, in particular, can allow an attacker to serve arbitrary content on the target's domain, enabling phishing, cookie theft, and reputation damage with minimal effort.

This phase combines passive techniques (zero interaction with target infrastructure) and active techniques (DNS brute-forcing that queries the target's DNS servers). Passive enumeration should always be performed first to build a baseline before any active probing.

## Technical Deep-Dive

### Passive Subdomain Enumeration

Passive techniques query third-party data sources without touching the target's infrastructure.

#### Certificate Transparency Logs

CT logs record every publicly issued SSL/TLS certificate, making them the most comprehensive source for subdomain discovery.

```bash
# crt.sh query
curl -s "https://crt.sh/?q=%25.target.com&output=json" | \
  jq -r '.[].name_value' | sed 's/\*\.//g' | sort -u > ct_subdomains.txt

# Certspotter
curl -s "https://api.certspotter.com/v1/issuances?domain=target.com&include_subdomains=true&expand=dns_names" | \
  jq -r '.[].dns_names[]' | sort -u

# Google Certificate Transparency
# https://transparencyreport.google.com/https/certificates
```

#### DNS Aggregator Services

Multiple services aggregate passive DNS data from various sources.

```bash
# subfinder - multi-source passive enumeration
subfinder -d target.com -all -o subfinder_results.txt

# amass passive mode
amass enum -passive -d target.com -o amass_passive.txt

# Combine sources manually
# SecurityTrails API
curl -s "https://api.securitytrails.com/v1/domain/target.com/subdomains" \
  -H "APIKEY: YOUR_KEY" | jq -r '.subdomains[]' | sed 's/$/.target.com/'

# VirusTotal
curl -s "https://www.virustotal.com/api/v3/domains/target.com/subdomains" \
  -H "x-apikey: YOUR_KEY" | jq -r '.data[].id'

# AlienVault OTX
curl -s "https://otx.alienvault.com/api/v1/indicators/domain/target.com/passive_dns" | \
  jq -r '.passive_dns[].hostname' | sort -u

# Shodan
shodan search "hostname:target.com" --fields hostnames | tr ',' '\n' | sort -u

# Chaos by ProjectDiscovery (for bug bounty programs)
chaos -d target.com -o chaos_results.txt

# Web archive URLs for subdomains
curl -s "https://web.archive.org/cdx/search/cdx?url=*.target.com/*&output=json&fl=original&collapse=urlkey" | \
  jq -r '.[][]' | unfurl -u domains | sort -u
```

#### Comprehensive Passive Pipeline

```bash
# Run multiple passive sources and merge results
subfinder -d target.com -silent -o /tmp/subfinder.txt
amass enum -passive -d target.com -o /tmp/amass.txt
curl -s "https://crt.sh/?q=%25.target.com&output=json" | \
  jq -r '.[].name_value' | sed 's/\*\.//g' > /tmp/crt.txt

# Merge and deduplicate
cat /tmp/subfinder.txt /tmp/amass.txt /tmp/crt.txt | sort -u > all_subdomains.txt
echo "Total unique subdomains: $(wc -l < all_subdomains.txt)"
```

### Active Subdomain Brute-Forcing

Active enumeration sends DNS queries to discover subdomains not indexed by passive sources.

```bash
# puredns - fast DNS brute-forcing with wildcard filtering
puredns bruteforce /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  target.com -r resolvers.txt -o puredns_results.txt

# massdns - high-performance DNS resolution
# First, create candidate list
cat /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt | \
  sed "s/$/.target.com/" > candidates.txt

# Resolve candidates
massdns -r resolvers.txt -t A -o S -w massdns_results.txt candidates.txt

# gobuster DNS mode
gobuster dns -d target.com \
  -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  -t 50 -o gobuster_dns.txt

# dnsrecon brute-force
dnsrecon -d target.com -D /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt -t brt

# amass active enumeration (combines passive + active)
amass enum -active -d target.com -brute -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt -o amass_active.txt
```

**Wordlist selection for brute-forcing:**

| Wordlist | Size | Use Case |
|----------|------|----------|
| subdomains-top1million-5000.txt | 5,000 | Quick initial scan |
| subdomains-top1million-20000.txt | 20,000 | Standard assessment |
| subdomains-top1million-110000.txt | 110,000 | Comprehensive scan |
| dns-Jhaddix.txt | ~300,000 | Bug bounty depth |
| n0kovo_subdomains_huge.txt | 3M+ | Exhaustive scan |

**Resolver list**: Always use a curated list of reliable public DNS resolvers to avoid false results.

```bash
# Download fresh resolver list
curl -s https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt -o resolvers.txt
```

### DNS Zone Transfer Testing

Misconfigured DNS servers may allow zone transfers, exposing the entire DNS zone.

```bash
# Identify name servers
dig NS target.com +short

# Attempt zone transfer against each name server
dig AXFR target.com @ns1.target.com
dig AXFR target.com @ns2.target.com

# dnsrecon zone transfer
dnsrecon -d target.com -t axfr

# nmap DNS zone transfer script
nmap --script dns-zone-transfer -p 53 ns1.target.com
```

Zone transfers are rarely successful against properly configured servers, but should always be tested. A successful zone transfer reveals the complete subdomain inventory.

### Permutation and Alteration Scanning

Generate variations of known subdomains to discover related hosts.

```bash
# alterx - pattern-based subdomain generation
echo "api.target.com" | alterx -o alterx_results.txt
# Generates: api-v2.target.com, api-staging.target.com, api-dev.target.com, etc.

# alterx with custom patterns
cat known_subdomains.txt | alterx -p "{{word}}-{{suffix}}" \
  -pp "suffix=dev,staging,test,uat,qa,prod,internal,old,new,beta,alpha,v2,v3"

# gotator for subdomain permutations
gotator -sub known_subdomains.txt -perm /usr/share/seclists/Discovery/DNS/dns-prefixes.txt -depth 1 | \
  puredns resolve -r resolvers.txt

# Common permutation patterns
# dev-api.target.com, api-dev.target.com
# staging-app.target.com, app-staging.target.com
# internal-admin.target.com, admin-internal.target.com
# v2-api.target.com, api-v2.target.com
# test.api.target.com (subdomain of subdomain)
```

### Subdomain Takeover Identification

Subdomain takeover occurs when a DNS record points to an external service that is no longer claimed. An attacker can claim the resource and serve content on the target's subdomain.

```bash
# Check for dangling CNAME records
cat all_subdomains.txt | while read sub; do
  cname=$(dig CNAME "$sub" +short)
  [ -n "$cname" ] && echo "$sub -> $cname"
done > cname_records.txt

# nuclei takeover detection templates
nuclei -l all_subdomains.txt -t takeovers/ -o takeover_results.txt

# subjack - automated takeover detection
subjack -w all_subdomains.txt -t 50 -timeout 30 -o subjack_results.txt -ssl

# can-i-take-over-xyz reference check
# https://github.com/EdOverflow/can-i-take-over-xyz
```

**Common takeover-vulnerable services:**

| Service | CNAME Pattern | Indicator |
|---------|--------------|-----------|
| GitHub Pages | `*.github.io` | "There isn't a GitHub Pages site here" |
| Heroku | `*.herokuapp.com` | "No such app" |
| AWS S3 | `*.s3.amazonaws.com` | "NoSuchBucket" |
| Azure | `*.azurewebsites.net` | "404 Web Site not found" |
| Shopify | `*.myshopify.com` | "Sorry, this shop is currently unavailable" |
| Fastly | `*.fastly.net` | "Fastly error: unknown domain" |
| Pantheon | `*.pantheonsite.io` | "404 error unknown site" |
| Tumblr | `*.tumblr.com` | "There's nothing here" |
| WordPress.com | `*.wordpress.com` | "Do you want to register" |
| Unbounce | `*.unbouncepages.com` | "The requested URL was not found" |
| Surge.sh | `*.surge.sh` | "project not found" |

**Verification process:**

1. Identify CNAME pointing to external service
2. Confirm the external resource is unclaimed (service-specific error page)
3. Attempt to claim the resource on the service
4. If claimable, report as subdomain takeover vulnerability

### Cloud-Specific Subdomain Patterns

Cloud services create predictable subdomain patterns that can reveal additional infrastructure.

```bash
# AWS patterns
# *.s3.amazonaws.com, *.s3-us-east-1.amazonaws.com
# *.cloudfront.net
# *.elasticbeanstalk.com
# *.elb.amazonaws.com

# Azure patterns
# *.azurewebsites.net
# *.blob.core.windows.net
# *.cloudapp.azure.com
# *.azurefd.net
# *.trafficmanager.net

# GCP patterns
# *.web.app
# *.firebaseapp.com
# *.appspot.com
# *.cloudfunctions.net
# *.run.app

# Check cloud services for the target
for service in s3.amazonaws.com azurewebsites.net web.app firebaseapp.com herokuapp.com; do
  dig CNAME "target.${service}" +short 2>/dev/null
  curl -s -o /dev/null -w "%{http_code}" "https://target.${service}" 2>/dev/null
  echo " target.${service}"
done
```

### Virtual Host Enumeration on Known IPs

After resolving subdomains to IPs, check for additional virtual hosts on each IP.

```bash
# Resolve all subdomains to IPs
cat all_subdomains.txt | massdns -r resolvers.txt -t A -o S | \
  grep -oP '\d+\.\d+\.\d+\.\d+' | sort -u > ips.txt

# Brute-force virtual hosts on each IP
while read ip; do
  echo "=== $ip ==="
  ffuf -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
    -u "http://${ip}" -H "Host: FUZZ.target.com" \
    -fs <default_size> -mc all -t 20
done < ips.txt

# Reverse DNS lookup on discovered IPs
for ip in $(cat ips.txt); do
  dig -x "$ip" +short
done
```

### Resolving and Probing Discovered Subdomains

After enumeration, resolve and probe all discovered subdomains to identify live web services.

```bash
# Resolve all subdomains and filter live ones
puredns resolve all_subdomains.txt -r resolvers.txt -o resolved.txt

# HTTP probe with httpx
httpx -l resolved.txt -ports 80,443,8080,8443 \
  -status-code -title -tech-detect -server \
  -follow-redirects -o httpx_results.txt

# Categorize results
# Extract 200 responses (live applications)
grep "\[200\]" httpx_results.txt > live_200.txt

# Extract 401/403 responses (restricted but alive)
grep -E "\[401\]|\[403\]" httpx_results.txt > restricted.txt

# Extract 301/302 responses (redirects)
grep -E "\[301\]|\[302\]" httpx_results.txt > redirects.txt

# Screenshot all live hosts
gowitness file -f resolved.txt -P screenshots/
# or
cat resolved.txt | aquatone -out aquatone_results/
```

### Full Enumeration Pipeline

```bash
#!/bin/bash
# Complete subdomain enumeration pipeline
DOMAIN="target.com"
OUTPUT="recon_${DOMAIN}"
mkdir -p "$OUTPUT"

# 1. Passive enumeration
subfinder -d "$DOMAIN" -silent > "$OUTPUT/passive.txt"
amass enum -passive -d "$DOMAIN" >> "$OUTPUT/passive.txt" 2>/dev/null
curl -s "https://crt.sh/?q=%25.${DOMAIN}&output=json" | \
  jq -r '.[].name_value' 2>/dev/null >> "$OUTPUT/passive.txt"

# 2. Sort and deduplicate
sort -u "$OUTPUT/passive.txt" -o "$OUTPUT/unique.txt"

# 3. Active brute-force
puredns bruteforce /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  "$DOMAIN" -r resolvers.txt >> "$OUTPUT/unique.txt" 2>/dev/null
sort -u "$OUTPUT/unique.txt" -o "$OUTPUT/unique.txt"

# 4. Permutation scanning
cat "$OUTPUT/unique.txt" | alterx 2>/dev/null | \
  puredns resolve -r resolvers.txt >> "$OUTPUT/unique.txt" 2>/dev/null
sort -u "$OUTPUT/unique.txt" -o "$OUTPUT/unique.txt"

# 5. Resolve all
puredns resolve "$OUTPUT/unique.txt" -r resolvers.txt -o "$OUTPUT/resolved.txt"

# 6. HTTP probe
httpx -l "$OUTPUT/resolved.txt" -ports 80,443,8080,8443 \
  -status-code -title -td -server -o "$OUTPUT/httpx.txt" 2>/dev/null

# 7. Subdomain takeover check
nuclei -l "$OUTPUT/resolved.txt" -t takeovers/ -o "$OUTPUT/takeovers.txt" 2>/dev/null

echo "=== Results ==="
echo "Total unique subdomains: $(wc -l < "$OUTPUT/unique.txt")"
echo "Resolved subdomains: $(wc -l < "$OUTPUT/resolved.txt")"
echo "Live HTTP services: $(wc -l < "$OUTPUT/httpx.txt")"
```

### Burp Suite Integration

Subdomain enumeration is primarily a pre-proxy activity. Integrate results into Burp by:

1. Adding discovered subdomains to Target Scope (Target > Scope > Add)
2. Importing discovered URLs into Burp for spidering
3. Using Burp Collaborator to verify DNS interactions during subdomain takeover testing

### Tools Summary

| Tool | Purpose | Key Command |
|------|---------|-------------|
| subfinder | Multi-source passive enumeration | `subfinder -d target.com -all` |
| amass | Comprehensive enum (passive + active) | `amass enum -active -d target.com` |
| dnsrecon | DNS enumeration and zone transfers | `dnsrecon -d target.com -t axfr` |
| massdns | High-performance DNS resolution | `massdns -r resolvers.txt -t A` |
| puredns | DNS brute-forcing with wildcard filter | `puredns bruteforce wordlist domain` |
| alterx | Subdomain permutation generation | `echo "sub.domain" \| alterx` |
| httpx | HTTP probing and tech detection | `httpx -l subs.txt -td -status-code` |
| nuclei | Subdomain takeover detection | `nuclei -l subs.txt -t takeovers/` |

## Detection & Mitigation Awareness

**Passive techniques** generate zero traffic to the target and are undetectable.

**Active techniques** (DNS brute-forcing) generate DNS query volume that authoritative DNS servers can log. Defenders may detect:

- High volume of NXDOMAIN responses from a single source
- Sequential or patterned DNS queries suggesting wordlist-based enumeration
- DNS queries for non-existent subdomains

**Mitigations and their impact on testing:**

- **DNS rate limiting**: Slow down brute-force queries or distribute across resolvers
- **Wildcard DNS**: Some domains use wildcard records (`*.target.com`), causing all brute-force results to appear valid; use tools with wildcard detection (puredns, massdns with filtering)
- **Split-horizon DNS**: Internal subdomains may not resolve from external networks; test from internal positions when authorized
- **Cloud WAF protection**: Some CDN/WAF services block direct IP access, limiting virtual host enumeration

**OPSEC considerations:**

- Use public resolvers for DNS queries rather than querying the target's DNS directly
- Passive enumeration first, active brute-forcing only when needed
- Rate-limit active DNS queries to avoid triggering monitoring
- Document all discovered subdomains with resolution status for the engagement report

## Cross-References

- [Active Reconnaissance](active-recon.md)
- [Passive Reconnaissance](passive-recon.md)
- [Content Discovery](content-discovery.md)
- [Attack Surface Identification](../03-mapping-and-analysis/attack-surface-identification.md)

## References

- [OWASP WSTG: Review Webserver Metafiles for Information Leakage](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/03-Review_Webserver_Metafiles_for_Information_Leakage)
- [subfinder - ProjectDiscovery](https://github.com/projectdiscovery/subfinder)
- [amass - OWASP](https://github.com/owasp-amass/amass)
- [puredns](https://github.com/d3mondev/puredns)
- [massdns](https://github.com/blechschmidt/massdns)
- [alterx - ProjectDiscovery](https://github.com/projectdiscovery/alterx)
- [Can I Take Over XYZ?](https://github.com/EdOverflow/can-i-take-over-xyz)
- [httpx - ProjectDiscovery](https://github.com/projectdiscovery/httpx)
- [nuclei - ProjectDiscovery](https://github.com/projectdiscovery/nuclei)
