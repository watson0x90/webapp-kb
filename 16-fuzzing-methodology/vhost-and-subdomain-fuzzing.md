# Virtual Host and Subdomain Fuzzing

> **OWASP Mapping:** WSTG-INFO-04 — Enumerate Applications on Webserver
> **OWASP Top 10:** N/A
> **CWE:** N/A
> **Detection Risk:** Medium
> **Impact Risk:** Low

---

## Strategic Overview

Virtual host (vhost) fuzzing discovers hidden applications hosted on the same IP address by manipulating the HTTP Host header. Web servers use the Host header to route requests to different applications, meaning a single IP can serve dozens of distinct sites. Many of these are not publicly linked or DNS-resolved, including internal tools, staging environments, admin panels, and API backends.

Traditional subdomain enumeration finds domains with DNS records. Vhost fuzzing complements this by finding applications that share an IP but lack public DNS entries. These hidden vhosts frequently have weaker security controls because they were never intended for public access.

The combination of passive subdomain enumeration, DNS resolution, and active vhost fuzzing provides comprehensive coverage of an organization's attack surface on a given IP.

---

## Technical Deep-Dive

### Virtual Host Enumeration Methodology

**Phase 1: Identify target IPs**

Before vhost fuzzing, identify the IP addresses associated with the target:

```bash
# Resolve known domains to IPs
dig +short target.com
dig +short www.target.com
dig +short api.target.com

# Check for shared hosting (reverse DNS)
host 203.0.113.50

# Identify all IPs in scope from passive enumeration
cat subdomains.txt | while read sub; do
  ip=$(dig +short "$sub" 2>/dev/null | head -1)
  [ -n "$ip" ] && echo "$ip $sub"
done | sort -u > ip_mapping.txt
```

**Phase 2: Identify the default/catch-all response**

This is the most critical step. The server returns a default response for unrecognized Host headers. You must identify this baseline to filter it out during fuzzing:

```bash
# Send requests with random Host headers to identify the default response
curl -s -o /dev/null -w "%{http_code} %{size_download}" \
  -H "Host: thisdoesnotexist12345.target.com" http://203.0.113.50

curl -s -o /dev/null -w "%{http_code} %{size_download}" \
  -H "Host: randomvalue67890.target.com" http://203.0.113.50

# Note the response size and status code -- this is your baseline
# Common baselines: 302 redirect to main site, 200 with default page, 404
```

**Phase 3: Active vhost fuzzing with baseline filtering**

### ffuf Vhost Mode

ffuf is the fastest and most flexible tool for vhost fuzzing:

```bash
# Basic vhost fuzzing (filter by baseline response size)
ffuf -u http://203.0.113.50 -H "Host: FUZZ.target.com" \
  -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  -fs 4242

# With auto-calibration (ffuf determines baseline automatically)
ffuf -u http://203.0.113.50 -H "Host: FUZZ.target.com" \
  -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  -ac

# HTTPS vhost fuzzing (important: many vhosts only respond on HTTPS)
ffuf -u https://203.0.113.50 -H "Host: FUZZ.target.com" \
  -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  -ac

# Filter by multiple criteria
ffuf -u http://203.0.113.50 -H "Host: FUZZ.target.com" \
  -w wordlist.txt -fc 301,302 -fs 0,4242

# Output results to file
ffuf -u http://203.0.113.50 -H "Host: FUZZ.target.com" \
  -w wordlist.txt -ac -o vhosts.json -of json

# Rate-limited scanning (requests per second)
ffuf -u http://203.0.113.50 -H "Host: FUZZ.target.com" \
  -w wordlist.txt -ac -rate 50

# Using multiple wordlists with different patterns
ffuf -u http://203.0.113.50 -H "Host: FUZZ.target.com" \
  -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt:FUZZ \
  -ac -t 50
```

### gobuster Vhost Mode

```bash
# Basic vhost brute-force
gobuster vhost -u http://203.0.113.50 -w wordlist.txt --append-domain

# With target domain specified
gobuster vhost -u http://target.com -w wordlist.txt --append-domain

# HTTPS with certificate verification disabled
gobuster vhost -u https://203.0.113.50 -w wordlist.txt --append-domain -k

# With specific User-Agent and timeout
gobuster vhost -u http://203.0.113.50 -w wordlist.txt --append-domain \
  -a "Mozilla/5.0" --timeout 10s

# Note: gobuster's --append-domain flag appends the base domain to each
# wordlist entry. Without it, gobuster sends raw wordlist entries as Host values.
```

### wfuzz Vhost Mode

```bash
# Basic vhost fuzzing with wfuzz
wfuzz -u http://203.0.113.50 -H "Host: FUZZ.target.com" \
  -w wordlist.txt --hh 4242

# Filter by response code
wfuzz -u http://203.0.113.50 -H "Host: FUZZ.target.com" \
  -w wordlist.txt --hc 302

# Filter by word count
wfuzz -u http://203.0.113.50 -H "Host: FUZZ.target.com" \
  -w wordlist.txt --hw 100
```

### SNI-Based Vhost Fuzzing

TLS Server Name Indication (SNI) sends the requested hostname during the TLS handshake, before HTTP headers. Different SNI values may trigger different certificates, revealing hidden vhosts:

```bash
# Check what certificate is returned for different SNI values
echo | openssl s_client -connect 203.0.113.50:443 -servername admin.target.com 2>/dev/null | \
  openssl x509 -noout -subject -issuer

# Compare certificates for different hostnames
for sub in www api admin portal staging dev internal; do
  cert=$(echo | openssl s_client -connect 203.0.113.50:443 \
    -servername ${sub}.target.com 2>/dev/null | \
    openssl x509 -noout -fingerprint 2>/dev/null)
  echo "${sub}.target.com: $cert"
done

# Look for Subject Alternative Names (SANs) in certificates
echo | openssl s_client -connect 203.0.113.50:443 -servername target.com 2>/dev/null | \
  openssl x509 -noout -text 2>/dev/null | grep -A1 "Subject Alternative Name"
```

Certificate SANs often reveal additional vhosts without any fuzzing required.

### IP-Based Vhost Discovery

```bash
# Access IP directly without Host header to see default site
curl -s -k https://203.0.113.50/ -o default_response.html

# Some servers return different content for IP vs hostname access
curl -s -H "Host: 203.0.113.50" http://203.0.113.50/
curl -s -H "Host: target.com" http://203.0.113.50/

# Scan IP with Nmap to identify all listening web ports
nmap -sV -p 80,443,8080,8443,8000,8888,3000,5000,9090 203.0.113.50
```

### Internal and Development Vhost Naming Patterns

Development teams follow predictable naming conventions. Prioritize these patterns in your wordlist:

```
# Environment prefixes
dev, develop, development
staging, stage, stg
test, testing, tst
uat, qa, pre-prod, preprod
beta, alpha, sandbox
internal, intranet, corp

# Service prefixes
api, api-internal, api-v2, api-staging
admin, administrator, backend, backoffice
portal, dashboard, panel, console
mail, webmail, smtp, imap
vpn, remote, gateway
monitoring, grafana, kibana, prometheus
jenkins, ci, cd, build, deploy
git, gitlab, github, bitbucket, repo
wiki, confluence, docs, documentation
jira, tickets, issues, support
sso, auth, login, identity, idp
db, database, mysql, postgres, mongo, redis
mq, rabbitmq, kafka, queue
elk, elastic, logstash, splunk
vault, secrets, keycloak
```

### Cloud-Specific Vhost Patterns

Cloud-hosted applications use provider-specific domain patterns:

```
# Azure
*.azurewebsites.net
*.scm.azurewebsites.net    # Kudu management console
*.azurefd.net
*.blob.core.windows.net
*.table.core.windows.net

# AWS
*.elasticbeanstalk.com
*.s3.amazonaws.com
*.cloudfront.net
*.execute-api.amazonaws.com

# Google Cloud
*.appspot.com
*.web.app
*.firebaseapp.com
*.run.app
*.cloudfunctions.net

# Other platforms
*.herokuapp.com
*.netlify.app
*.vercel.app
*.pages.dev
*.workers.dev
```

### Response Analysis for Vhost Fuzzing

Interpreting results requires careful analysis:

| Indicator | Meaning | Action |
|-----------|---------|--------|
| Different response size | Unique content served | Investigate immediately |
| Different status code | Different routing | Check if auth-protected |
| Different page title | Different application | Add to scope |
| Redirect to different URL | Application exists | Follow redirect |
| Same size but different headers | Possible distinct app | Compare headers |
| TLS certificate change | Different service | Enumerate SANs |

```bash
# Extract and compare page titles from vhost results
for vhost in $(cat discovered_vhosts.txt); do
  title=$(curl -s -H "Host: $vhost" http://203.0.113.50/ | \
    grep -oP '(?<=<title>).*?(?=</title>)')
  echo "$vhost: $title"
done
```

### Chaining with Subdomain Enumeration

Combine passive subdomain discovery with active vhost fuzzing for maximum coverage:

```bash
# Step 1: Passive subdomain enumeration
subfinder -d target.com -o passive_subs.txt
amass enum -passive -d target.com -o amass_subs.txt
cat passive_subs.txt amass_subs.txt | sort -u > all_subs.txt

# Step 2: Resolve all subdomains
cat all_subs.txt | while read sub; do
  ip=$(dig +short "$sub" 2>/dev/null | head -1)
  if [ -n "$ip" ]; then
    echo "RESOLVED: $sub -> $ip"
  else
    echo "UNRESOLVED: $sub"
  fi
done | tee resolution_results.txt

# Step 3: Extract unresolved subdomains (candidates for vhost-only access)
grep "UNRESOLVED" resolution_results.txt | awk '{print $2}' > unresolved_subs.txt

# Step 4: Fuzz unresolved subdomains as vhosts against known IPs
ffuf -u http://203.0.113.50 -H "Host: FUZZ" \
  -w unresolved_subs.txt -ac

# Step 5: Also fuzz with standard wordlist for undiscovered vhosts
ffuf -u http://203.0.113.50 -H "Host: FUZZ.target.com" \
  -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  -ac
```

### Burp Suite Integration

**Target scope configuration for discovered vhosts:**

1. Add discovered vhosts to Target scope (Target > Scope settings)
2. Configure Burp to use the target IP and override the Host header
3. Use Match-and-Replace rules (Proxy > Options) to automatically set the Host header for testing specific vhosts

**Intruder for Host header fuzzing:**

1. Send any request to Intruder
2. Set the Host header value as the payload position: `Host: [payload].target.com`
3. Load a subdomain wordlist as payload
4. Configure Grep-Match to flag interesting responses (login forms, admin panels, error messages)
5. Sort results by response length to identify unique responses

---

## Detection & Mitigation Awareness

Vhost fuzzing is moderately detectable:

- **Web server logs:** Each vhost request is logged, and unrecognized Host headers stand out
- **WAF rules:** Some WAFs flag rapid Host header variations from a single IP
- **Rate limiting:** Host header fuzzing generates many requests to the same IP
- **IDS signatures:** Sequential alphabetical hostnames are a known scanning pattern

**Evasion considerations:**
- Throttle requests (20-50/second maximum for stealth)
- Randomize wordlist order
- Use realistic User-Agent headers
- Distribute across multiple source IPs if possible
- Focus on small, targeted wordlists rather than massive lists

---

## Cross-References

- [Subdomain Enumeration](../02-reconnaissance/subdomain-enumeration.md) -- Passive subdomain discovery that feeds into vhost fuzzing
- [Content Discovery](../02-reconnaissance/content-discovery.md) -- Directory and file fuzzing on discovered vhosts

---

## References

- ffuf: https://github.com/ffuf/ffuf
- gobuster: https://github.com/OJ/gobuster
- wfuzz: https://github.com/xmendez/wfuzz
- OWASP WSTG-INFO-04: https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/01-Information_Gathering/04-Enumerate_Applications_on_Webserver
- SecLists DNS Wordlists: https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS
- subfinder: https://github.com/projectdiscovery/subfinder
