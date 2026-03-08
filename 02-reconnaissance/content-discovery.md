# Content Discovery

> **OWASP Mapping:** WSTG-INFO-04 — Enumerate Applications on Webserver
> **OWASP Top 10:** A01:2021 Broken Access Control
> **CWE:** CWE-538 (Insertion of Sensitive Information into Externally-Accessible File or Directory)
> **Detection Risk:** High
> **Impact Risk:** Low

---

## Strategic Overview

Content discovery (also known as forced browsing or directory brute-forcing) identifies resources that are not linked from the application's visible interface but exist on the server. These hidden resources frequently include admin panels, backup files, configuration files, debug endpoints, and deprecated functionality that was never properly decommissioned.

This technique carries high detection risk because it generates a large volume of HTTP requests to non-existent paths, which produces distinctive patterns in web server logs and can trigger WAF rate-limiting or blocking. Despite this, content discovery remains one of the most productive reconnaissance activities, regularly uncovering critical findings such as exposed `.env` files with database credentials, `.git` directories with full source code, or backup database dumps.

Wordlist quality and filtering strategy are the two factors that most determine success. A targeted wordlist based on the identified technology stack will outperform a generic one every time.

## Technical Deep-Dive

### Directory Brute-Forcing Methodology

The general workflow for content discovery:

1. Fingerprint the technology stack to select appropriate wordlists
2. Run an initial scan with a small, high-quality wordlist
3. Analyze results and tune filters to eliminate false positives
4. Run targeted scans with technology-specific wordlists
5. Perform recursive scanning on discovered directories
6. Fuzz for backup files and hidden extensions

### Wordlist Selection

Choosing the right wordlist is critical. Match wordlists to the identified technology.

```
SecLists locations (standard paths):
/usr/share/seclists/Discovery/Web-Content/

General purpose:
  common.txt                    (~4,700 entries - fast initial scan)
  directory-list-2.3-medium.txt (~220,000 entries - comprehensive)
  raft-large-words.txt          (~120,000 entries)

Technology-specific:
  IIS.fuzz.txt
  apache.txt
  nginx.txt
  tomcat.txt
  CGIs.txt
  spring-boot.txt
  SharePoint-Enumerate.txt

CMS-specific:
  wordpress.fuzz.txt
  drupal.txt
  joomla-plugins.fuzz.txt

API-specific:
  api/api-endpoints.txt
  api/api-seen-in-wild.txt
  swagger.txt

File/extension-specific:
  web-extensions.txt
  backup-file-extensions.txt
```

### Core ffuf Commands

ffuf is the recommended tool for its speed, filtering capabilities, and flexibility.

```bash
# Basic directory discovery
ffuf -w /usr/share/seclists/Discovery/Web-Content/common.txt \
  -u https://target.com/FUZZ \
  -mc 200,204,301,302,307,401,403,405,500

# With response size filtering (eliminate false positives)
ffuf -w /usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt \
  -u https://target.com/FUZZ \
  -mc all -fs 1234

# Filter by word count (useful when response size varies slightly)
ffuf -w /usr/share/seclists/Discovery/Web-Content/common.txt \
  -u https://target.com/FUZZ \
  -mc all -fw 42

# Filter by line count
ffuf -w /usr/share/seclists/Discovery/Web-Content/common.txt \
  -u https://target.com/FUZZ \
  -mc all -fl 15

# Filter by regex in response body
ffuf -w /usr/share/seclists/Discovery/Web-Content/common.txt \
  -u https://target.com/FUZZ \
  -mc all -fr "Page Not Found|404"

# Rate-limited scanning (requests per second)
ffuf -w /usr/share/seclists/Discovery/Web-Content/common.txt \
  -u https://target.com/FUZZ \
  -rate 50

# Output results to file
ffuf -w /usr/share/seclists/Discovery/Web-Content/common.txt \
  -u https://target.com/FUZZ \
  -o results.json -of json
```

### Recursive vs Flat Scanning

```bash
# Recursive scanning with ffuf (scan discovered directories)
ffuf -w /usr/share/seclists/Discovery/Web-Content/common.txt \
  -u https://target.com/FUZZ \
  -recursion -recursion-depth 2

# feroxbuster is designed for recursive scanning
feroxbuster -u https://target.com -w /usr/share/seclists/Discovery/Web-Content/common.txt \
  --depth 3 --threads 50

# feroxbuster with automatic filtering
feroxbuster -u https://target.com -w /usr/share/seclists/Discovery/Web-Content/common.txt \
  --smart-filter --auto-tune

# Targeted recursive scan on discovered directory
ffuf -w /usr/share/seclists/Discovery/Web-Content/common.txt \
  -u https://target.com/api/FUZZ \
  -recursion -recursion-depth 2
```

**Strategy guidance**: Start with a flat scan using a medium wordlist. Once interesting directories are found (e.g., `/api/`, `/admin/`, `/internal/`), run recursive scans against those specific paths with a smaller wordlist.

### Status Code Filtering

Understanding HTTP status codes is essential for filtering meaningful results.

| Code | Meaning | Action |
|------|---------|--------|
| 200 | OK - Resource exists | Investigate content |
| 204 | No Content | May indicate valid endpoint (APIs) |
| 301/302 | Redirect | Follow and check destination |
| 307/308 | Temporary/Permanent Redirect | Follow redirect |
| 401 | Unauthorized | Valid resource requiring authentication |
| 403 | Forbidden | Exists but access denied - note for bypass |
| 405 | Method Not Allowed | Try other HTTP methods |
| 500 | Internal Server Error | May indicate valid endpoint with error |

```bash
# Match only specific codes
ffuf -w wordlist.txt -u https://target.com/FUZZ -mc 200,301,302,401,403

# Match all codes, then filter unwanted ones
ffuf -w wordlist.txt -u https://target.com/FUZZ -mc all -fc 404
```

### Response Size Filtering

Many web applications return custom 404 pages with a 200 status code, making status-code filtering unreliable. Response size filtering solves this.

```bash
# Step 1: Determine the default 404 response size
curl -s -o /dev/null -w "%{size_download}" https://target.com/nonexistent12345

# Step 2: Filter that size
ffuf -w wordlist.txt -u https://target.com/FUZZ -fs 4523

# Multiple sizes (some apps vary slightly)
ffuf -w wordlist.txt -u https://target.com/FUZZ -fs 4523,4524,4525

# Auto-calibration mode (ffuf determines filter automatically)
ffuf -w wordlist.txt -u https://target.com/FUZZ -ac
```

### File Extension Fuzzing

Discover files with specific extensions that may contain sensitive data.

```bash
# Fuzz with multiple extensions
ffuf -w /usr/share/seclists/Discovery/Web-Content/common.txt \
  -u https://target.com/FUZZ \
  -e .php,.asp,.aspx,.jsp,.html,.js,.json,.xml,.txt,.cfg,.bak,.old,.sql,.log,.env,.config

# Targeted backup file discovery
ffuf -w /usr/share/seclists/Discovery/Web-Content/common.txt \
  -u https://target.com/FUZZ \
  -e .bak,.old,.orig,.save,.swp,.swo,.tmp,~,.copy,.dist,.sample

# Specific file pattern fuzzing
ffuf -w /usr/share/seclists/Discovery/Web-Content/common.txt \
  -u https://target.com/FUZZ.bak
```

### Backup File Patterns

Applications frequently leave backup files accessible. These patterns vary by editor and OS.

```bash
# Common backup file patterns for a known file (e.g., config.php)
for ext in .bak .old .orig .save .swp .swo .tmp "~" .copy .dist .sample \
  .php.bak .php.old .php~ .php.save .php.swp .php.orig; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com/config${ext}")
  [ "$code" != "404" ] && echo "[${code}] config${ext}"
done

# Editor backup patterns
# vim:     .file.php.swp, .file.php.swo, file.php~
# emacs:   file.php~, #file.php#
# nano:    file.php.save
# Windows: Copy of file.php, file.php.bak
# macOS:   file.php.DS_Store

# Comprehensive backup scan with ffuf
ffuf -w /usr/share/seclists/Discovery/Web-Content/common.txt \
  -u https://target.com/FUZZ \
  -e .bak,.old,.orig,~,.swp,.swo,.save,.tmp,.dist,.sample,.inc,.copy
```

### Configuration File Discovery

Configuration files are high-value targets that often contain credentials and internal paths.

```bash
# Critical configuration files to check
for file in .env .env.local .env.production .env.backup .env.old \
  web.config web.config.bak .htaccess .htpasswd \
  nginx.conf server-info server-status \
  wp-config.php wp-config.php.bak wp-config.php.old \
  config.php database.yml settings.py .settings \
  application.properties application.yml \
  appsettings.json appsettings.Development.json \
  .git/HEAD .git/config .svn/entries \
  composer.json package.json Gemfile requirements.txt \
  Dockerfile docker-compose.yml .dockerenv \
  phpinfo.php info.php test.php; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com/$file")
  [ "$code" != "404" ] && echo "[${code}] $file"
done
```

### API Endpoint Discovery

```bash
# API path fuzzing
ffuf -w /usr/share/seclists/Discovery/Web-Content/api/api-endpoints.txt \
  -u https://target.com/FUZZ

# Common API documentation endpoints
for path in /swagger /swagger-ui /swagger-ui.html /swagger.json /swagger.yaml \
  /api-docs /api/docs /openapi.json /openapi.yaml \
  /graphql /graphiql /playground /graphql/console \
  /api/v1 /api/v2 /api/v3 /api/health /api/status \
  /actuator /actuator/health /actuator/env /actuator/beans \
  /_debug /debug /trace /metrics; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com$path")
  [ "$code" != "404" ] && echo "[${code}] $path"
done

# API versioning enumeration
for v in 1 2 3 4 5; do
  ffuf -w /usr/share/seclists/Discovery/Web-Content/common.txt \
    -u "https://target.com/api/v${v}/FUZZ" -mc 200,301,302,401,403
done
```

### Virtual Host / Vhost Brute-Forcing

```bash
# Discover vhosts that respond differently
ffuf -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  -u https://target.com \
  -H "Host: FUZZ.target.com" \
  -fs <default_response_size>

# gobuster vhost mode
gobuster vhost -u https://target.com \
  -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  --append-domain
```

### Burp Suite Integration

Burp provides several content discovery capabilities:

1. **Engagement Tools > Discover Content**: Built-in content discovery that uses intelligent spidering combined with wordlist-based brute-forcing
   - Right-click on a host in the Target sitemap
   - Select "Engagement tools" > "Discover content"
   - Configure session, wordlist, and recursion settings

2. **Intruder for Custom Fuzzing**:
   - Send a request to Intruder
   - Set the path as the payload position: `GET /FUZZ HTTP/1.1`
   - Load a custom wordlist as the payload
   - Configure grep-extract rules to identify interesting responses

3. **Content Discovery via Passive Spider**:
   - Browse the application with Burp proxy active
   - Review the Target sitemap for linked but unvisited content
   - Check the "Linked/Unlinked" column in the sitemap

4. **Response Comparison**: Use Comparer to diff responses and identify meaningful vs. generic 404s

### Other Tools

```bash
# gobuster directory mode
gobuster dir -u https://target.com \
  -w /usr/share/seclists/Discovery/Web-Content/common.txt \
  -t 50 -o gobuster_results.txt

# dirsearch with smart extensions
dirsearch -u https://target.com -e php,asp,aspx,jsp,html,js,json \
  --deep-recursive --force-recursive -t 50

# dirb (simpler but reliable)
dirb https://target.com /usr/share/dirb/wordlists/common.txt
```

## Detection & Mitigation Awareness

Content discovery is highly detectable. Defenders will observe:

- **High request volume**: Hundreds or thousands of requests to non-existent paths in rapid succession
- **Sequential patterns**: Alphabetically ordered path requests (obvious wordlist scan)
- **Consistent User-Agent**: Same UA string across all requests
- **403/404 spike**: Abnormal increase in error responses from a single IP
- **WAF alerts**: Most WAFs detect brute-force directory scanning

**Common mitigations and their impact on testing:**

- **Rate limiting**: Reduce scan rate (`ffuf -rate 20`), use delays
- **WAF blocking**: Rotate User-Agent strings, add delays, use smaller targeted wordlists
- **IP blocking**: Rotate source IPs if authorized, use slower scan rates
- **Custom 404 pages**: Use size/word/line filtering instead of status code filtering
- **CAPTCHAs**: May block automated scanning entirely; use headless browser approach

**OPSEC tips for testers:**

- Start with small wordlists and escalate only if needed
- Use realistic User-Agent strings
- Rate-limit scans to avoid triggering blocks
- Scan during business hours when web traffic is high to blend in
- Use `ffuf -ac` auto-calibration to minimize false positives

## Cross-References

- [Application Mapping](../03-mapping-and-analysis/application-mapping.md)
- [Active Reconnaissance](active-recon.md)
- [Technology Fingerprinting](technology-fingerprinting.md)
- [JavaScript Analysis](javascript-analysis.md)
- [Source Code Exposure](../12-error-handling-and-info-disclosure/source-code-exposure.md)
- [Wordlist Curation](../../16-fuzzing-methodology/wordlist-curation.md) -- Wordlist curation and optimization for content discovery

## References

- [OWASP WSTG: Enumerate Applications on Webserver](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/04-Enumerate_Applications_on_Webserver)
- [ffuf Wiki](https://github.com/ffuf/ffuf/wiki)
- [feroxbuster](https://github.com/epi052/feroxbuster)
- [gobuster](https://github.com/OJ/gobuster)
- [dirsearch](https://github.com/maurosoria/dirsearch)
- [SecLists](https://github.com/danielmiessler/SecLists)
- [Assetnote Wordlists](https://wordlists.assetnote.io/)
