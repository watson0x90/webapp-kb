# Active Reconnaissance

> **OWASP Mapping:** WSTG-INFO-04 — Enumerate Applications on Webserver
> **OWASP Top 10:** N/A (Information Gathering Phase)
> **CWE:** CWE-200 (Exposure of Sensitive Information)
> **Detection Risk:** Medium
> **Impact Risk:** Low

---

## Strategic Overview

Active reconnaissance involves directly interacting with the target to discover services, applications, and entry points. Unlike passive recon, active probing generates traffic that can be logged and potentially trigger security alerts. This phase bridges the gap between intelligence gathering and vulnerability assessment.

Active recon is essential for every web application engagement because it reveals the actual attack surface: listening services, application frameworks, virtual hosts, exposed administrative interfaces, and misconfigured HTTP methods. Many findings from this phase, such as default credentials on admin panels or unrestricted HTTP methods, can be immediately exploitable.

The detection risk is medium because port scanning and HTTP probing generate logs, but most organizations lack the monitoring to distinguish reconnaissance from normal traffic unless the scanning is extremely aggressive.

## Technical Deep-Dive

### Port Scanning for Web Services

Focus scanning on ports commonly associated with web services rather than performing full 65535-port scans, which are noisy and time-consuming.

```bash
# Common web service ports - fast initial scan
nmap -sS -p 80,443,8080,8443,8000,8888,3000,4443,9443,5000,9090,7443 target.com

# Comprehensive web port scan with service detection
nmap -sV -sC -p 80,443,8000-8999,9000-9099,3000-3999,4443,5000-5001,7443 target.com

# Full port scan to find non-standard web servers
nmap -sS -p- --min-rate 5000 target.com -oG full_scan.gnmap
grep "open" full_scan.gnmap

# HTTP service detection on all open ports
nmap -sV --script http-title,http-server-header -p <open_ports> target.com

# Scan multiple targets from recon results
nmap -sV -p 80,443,8080,8443 -iL targets.txt -oA web_scan
```

Key web service ports to check:

| Port | Common Service |
|------|---------------|
| 80 | HTTP |
| 443 | HTTPS |
| 8080 | HTTP Proxy / Tomcat / Jenkins |
| 8443 | HTTPS Alt / Tomcat SSL |
| 3000 | Node.js / Grafana / Gitea |
| 4443 | HTTPS Alt |
| 5000 | Flask / Docker Registry |
| 8000 | Django / Python HTTP |
| 8888 | Jupyter / HTTP Alt |
| 9090 | Prometheus / Cockpit |
| 9443 | WSO2 / HTTPS Alt |

### Service Version Identification

Accurate version identification enables targeted vulnerability research.

```bash
# Nmap service version detection with HTTP scripts
nmap -sV --version-intensity 5 -p 80,443 target.com

# HTTP-specific NSE scripts
nmap --script http-headers,http-methods,http-title,http-favicon-hash -p 80,443 target.com

# httpx for fast HTTP probing across many hosts
echo "target.com" | httpx -ports 80,443,8080,8443 -status-code -title -tech-detect -server

# Probe a list of hosts
httpx -l subdomains.txt -ports 80,443,8080,8443 -status-code -title -server -td -o httpx_results.txt

# curl for manual header inspection
curl -sI https://target.com
curl -sI https://target.com -H "Host: target.com" --http2
```

### Virtual Host Discovery

Multiple web applications often share a single IP address via virtual hosting. Discovering these reveals additional attack surface.

```bash
# Brute-force virtual hosts with ffuf
ffuf -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  -u http://target.com -H "Host: FUZZ.target.com" \
  -fs <default_size>

# Filter by response size to eliminate defaults
ffuf -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt \
  -u https://10.0.0.1 -H "Host: FUZZ.target.com" \
  -mc all -fs 1234

# gobuster vhost mode
gobuster vhost -u http://target.com -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt

# Use known IPs from DNS resolution
# If target.com resolves to 203.0.113.50, try other domains on that IP
curl -s http://203.0.113.50 -H "Host: staging.target.com"
curl -s http://203.0.113.50 -H "Host: dev.target.com"
curl -s http://203.0.113.50 -H "Host: internal.target.com"
```

### HTTP Methods Testing

Misconfigured HTTP methods can lead to information disclosure, file upload, or cross-site tracing.

```bash
# Nmap HTTP methods detection
nmap --script http-methods --script-args http-methods.url-path="/" -p 80,443 target.com

# curl to test individual methods
curl -s -X OPTIONS https://target.com/ -I
curl -s -X TRACE https://target.com/ -I
curl -s -X PUT https://target.com/test.txt -d "test content" -I
curl -s -X DELETE https://target.com/test.txt -I

# Test WebDAV methods
curl -s -X PROPFIND https://target.com/ -H "Depth: 1" -I
curl -s -X MKCOL https://target.com/testdir/ -I
```

**Security implications by method:**

| Method | Risk | Impact |
|--------|------|--------|
| OPTIONS | Low | Information disclosure of allowed methods |
| TRACE | Medium | Cross-Site Tracing (XST), cookie theft |
| PUT | Critical | Arbitrary file upload |
| DELETE | Critical | File/resource deletion |
| PROPFIND | Medium | WebDAV directory listing |
| MOVE/COPY | High | File manipulation via WebDAV |

### Well-Known File Analysis

Standard files at predictable paths often expose valuable intelligence.

```bash
# robots.txt - reveals hidden paths
curl -s https://target.com/robots.txt

# sitemap.xml - full URL listing
curl -s https://target.com/sitemap.xml
curl -s https://target.com/sitemap_index.xml

# security.txt - security contact and policy
curl -s https://target.com/.well-known/security.txt

# humans.txt - team information
curl -s https://target.com/humans.txt

# openid-configuration
curl -s https://target.com/.well-known/openid-configuration | jq .

# Check for common well-known paths
for path in robots.txt sitemap.xml .well-known/security.txt crossdomain.xml clientaccesspolicy.xml; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com/$path")
  echo "$path: $code"
done
```

`robots.txt` Disallow entries frequently point to admin panels, internal tools, and sensitive directories that are explicitly hidden from search engines but still accessible.

### Admin Panel Discovery

```bash
# Common admin panel paths
for path in admin administrator wp-admin wp-login.php /admin/login /manage /console \
  /manager/html /admin.php /cpanel /phpmyadmin /adminer /solr /jenkins /grafana \
  /_admin /backstage /cms /panel /dashboard /webadmin; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com$path")
  [ "$code" != "404" ] && echo "[${code}] $path"
done

# Using ffuf with admin panel wordlist
ffuf -w /usr/share/seclists/Discovery/Web-Content/admin-panels.txt \
  -u https://target.com/FUZZ -mc 200,301,302,401,403
```

### Default Credentials Checking

When admin interfaces are discovered, test for default credentials before proceeding with other attacks.

```
Common default credentials by platform:
- Tomcat Manager:  tomcat:tomcat, admin:admin, manager:manager
- Jenkins:         admin:admin (or no password on initial setup)
- Grafana:         admin:admin
- phpMyAdmin:      root:<empty>, root:root
- Spring Actuator: (no auth by default on older versions)
- Kibana/Elastic:  elastic:changeme
- Portainer:       (set on first access)
- WordPress:       admin:admin, admin:password
- Joomla:          admin:admin
- Drupal:          admin:admin
```

Never brute-force credentials without authorization. Check for default credentials only.

### Burp Suite Integration

During active reconnaissance, configure Burp Suite to passively capture traffic:

1. **Proxy Setup**: Route browser traffic through Burp (127.0.0.1:8080)
2. **Scope Configuration**: Add target domains to Target Scope based on passive recon findings
3. **Passive Logging**: Browse the application manually while Burp logs all requests/responses
4. **Spider/Crawler**: Use Burp's crawler to map the application after initial manual browsing
5. **Sitemap Review**: Analyze the Target sitemap for discovered endpoints, parameters, and technologies
6. **HTTP History**: Review captured requests for interesting headers, cookies, and redirects

Configure passive scanning to identify technologies, frameworks, and potential issues during browsing without sending additional requests.

### Tools Summary

| Tool | Purpose | Key Usage |
|------|---------|-----------|
| nmap | Port/service scanning | `nmap -sV --script http-* -p 80,443 target` |
| httpx | Fast HTTP probing | `httpx -l hosts.txt -td -status-code` |
| ffuf | Virtual host brute-forcing | `ffuf -H "Host: FUZZ.target.com" -u http://IP` |
| gobuster | Directory/vhost enumeration | `gobuster vhost -u target.com -w wordlist` |
| curl | Manual HTTP inspection | `curl -sI -X OPTIONS target.com` |

## Detection & Mitigation Awareness

Active reconnaissance generates detectable traffic. Defenders may observe:

- **Port scans**: Firewall/IDS logs showing SYN packets to multiple ports from a single source
- **HTTP probing**: Web server logs with rapid sequential requests to non-existent paths
- **Virtual host scanning**: Repeated requests with varying Host headers
- **HTTP method testing**: Unusual methods (TRACE, PUT, DELETE) in access logs
- **User-Agent strings**: Default tool signatures (nmap, curl, httpx) in server logs

**Common mitigations that affect testing:**

- Rate limiting and IP-based throttling (slow down scans or rotate source IPs)
- WAF blocking of scanning tools (modify User-Agent, adjust scan speed)
- Non-standard port configurations (always scan beyond default ports)
- Host header validation (some servers reject unrecognized Host headers)
- Admin panel IP restrictions (may need VPN or internal network access)

**OPSEC considerations:**

- Throttle scans to blend with normal traffic (nmap `--scan-delay`, ffuf `-rate`)
- Randomize User-Agent strings
- Avoid scanning outside the agreed-upon scope
- Document all scanning activity with timestamps for deconfliction

## Cross-References

- [Technology Fingerprinting](technology-fingerprinting.md)
- [Content Discovery](content-discovery.md)
- [Subdomain Enumeration](subdomain-enumeration.md)
- [Attack Surface Identification](../03-mapping-and-analysis/attack-surface-identification.md)

## References

- [OWASP WSTG: Enumerate Applications on Webserver](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/04-Enumerate_Applications_on_Webserver)
- [Nmap NSE HTTP Scripts](https://nmap.org/nsedoc/categories/http.html)
- [httpx - ProjectDiscovery](https://github.com/projectdiscovery/httpx)
- [ffuf - Fuzz Faster U Fool](https://github.com/ffuf/ffuf)
- [SecLists - Discovery Wordlists](https://github.com/danielmiessler/SecLists)
