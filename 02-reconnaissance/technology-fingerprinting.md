# Technology Fingerprinting

> **OWASP Mapping:** WSTG-INFO-08 — Fingerprint Web Application Framework
> **OWASP Top 10:** N/A (Information Gathering Phase)
> **CWE:** CWE-200 (Exposure of Sensitive Information)
> **Detection Risk:** Low
> **Impact Risk:** Low

---

## Strategic Overview

Technology fingerprinting identifies the specific software, frameworks, libraries, and infrastructure components that make up a web application. This intelligence directly determines which vulnerabilities to test for, which exploitation techniques to use, and which default configurations to check.

Accurate fingerprinting transforms a generic assessment into a targeted one. Knowing that a target runs Django 4.x on Nginx behind Cloudflare informs entirely different testing strategies than discovering ASP.NET on IIS behind Azure Front Door. Framework-specific vulnerabilities, default configurations, and known bypass techniques all depend on correct identification.

Most fingerprinting techniques are low-risk because they rely on analyzing normal HTTP responses, requiring no unusual requests that might trigger alerts.

## Technical Deep-Dive

### Server Headers Analysis

HTTP response headers are the most direct source of technology information.

```bash
# Fetch all response headers
curl -sI https://target.com

# Common revealing headers
# Server: Apache/2.4.52 (Ubuntu)
# Server: nginx/1.24.0
# Server: Microsoft-IIS/10.0
# X-Powered-By: PHP/8.2.0
# X-Powered-By: Express
# X-Powered-By: ASP.NET
# X-AspNet-Version: 4.0.30319
# X-AspNetMvc-Version: 5.2
# X-Generator: Drupal 10
# X-Drupal-Cache: HIT
# X-Varnish: 12345678
# X-Cache: HIT from CloudFront

# Check multiple endpoints for different headers
for path in / /index.html /api /login /404; do
  echo "=== $path ==="
  curl -sI "https://target.com$path" | grep -iE "^(server|x-powered|x-asp|x-generator|x-drupal|x-varnish|x-cache|x-frame|x-content|via|set-cookie):"
done

# Follow redirects to see all headers in chain
curl -sIL https://target.com
```

**Headers that reveal CDN/proxy layers:**

| Header | Indicates |
|--------|-----------|
| `CF-Ray` | Cloudflare |
| `X-Cache: HIT from CloudFront` | AWS CloudFront |
| `X-Azure-Ref` | Azure Front Door |
| `X-Served-By: cache-*` | Fastly |
| `Via: 1.1 varnish` | Varnish Cache |
| `X-Akamai-*` | Akamai |
| `X-CDN: Incapsula` | Imperva Incapsula |

### Cookie Naming Conventions

Session cookie names are strong indicators of the server-side technology.

| Cookie Name | Technology |
|-------------|-----------|
| `JSESSIONID` | Java (Tomcat, JBoss, Spring) |
| `PHPSESSID` | PHP |
| `ASP.NET_SessionId` | ASP.NET |
| `.AspNetCore.Session` | ASP.NET Core |
| `connect.sid` | Node.js (Express with express-session) |
| `_session_id` | Ruby on Rails |
| `csrftoken` + `sessionid` | Django |
| `laravel_session` | Laravel (PHP) |
| `CGISESSID` | Perl CGI |
| `rack.session` | Ruby Rack |
| `wp-settings-*` | WordPress |
| `Drupal.visitor.*` | Drupal |
| `PLAY_SESSION` | Play Framework (Scala/Java) |
| `_gorilla_csrf` | Go (Gorilla toolkit) |

```bash
# Extract cookies from response
curl -sI https://target.com | grep -i "set-cookie"

# Follow redirects (login pages often set cookies)
curl -sIL https://target.com/login | grep -i "set-cookie"
```

### HTML Source Analysis

The HTML source reveals frameworks, CMS platforms, JavaScript libraries, and build tools.

```bash
# Download and analyze the page source
curl -s https://target.com | head -100

# Check meta generator tag
curl -s https://target.com | grep -i "generator"
# <meta name="generator" content="WordPress 6.4.2" />
# <meta name="generator" content="Drupal 10 (https://www.drupal.org)" />
# <meta name="generator" content="Joomla! - Open Source Content Management" />

# Check for framework-specific elements
curl -s https://target.com | grep -iE "(wp-content|wp-includes|drupal|joomla|magento|shopify)"

# JavaScript framework detection
curl -s https://target.com | grep -iE "(react|angular|vue|next|nuxt|svelte|ember)"

# CSS framework detection
curl -s https://target.com | grep -iE "(bootstrap|tailwind|bulma|foundation|materialize)"

# Check for comments revealing info
curl -s https://target.com | grep -E "<!--.*-->"
```

**Framework-specific HTML indicators:**

- **React**: `<div id="root">`, `data-reactroot`, `__NEXT_DATA__` (Next.js)
- **Angular**: `ng-app`, `ng-controller`, `_ngcontent-*`, `<app-root>`
- **Vue.js**: `data-v-*` attributes, `id="app"` with `__vue__`
- **Next.js**: `<script id="__NEXT_DATA__">`, `/_next/static/`
- **Nuxt.js**: `__NUXT__`, `/_nuxt/`
- **WordPress**: `/wp-content/`, `/wp-includes/`, `wp-json`
- **Drupal**: `/sites/default/`, `Drupal.settings`, `/core/misc/drupal.js`

### Error Page Fingerprinting

Default error pages are reliable fingerprints since many deployments never customize them.

```bash
# Request a non-existent page to trigger 404
curl -s https://target.com/nonexistent-page-12345

# Request with invalid method
curl -s -X INVALID https://target.com/

# Trigger 500 errors with malformed input
curl -s "https://target.com/index.php?id='"
curl -s "https://target.com/" -H "Content-Type: application/json" -d '{"invalid'

# Trigger 405 Method Not Allowed
curl -s -X DELETE https://target.com/
```

**Default error page signatures:**

- **Apache**: "Not Found - The requested URL was not found on this server."
- **Nginx**: "404 Not Found" with "nginx" footer
- **IIS**: Detailed yellow/white error page with ASP.NET stack traces
- **Tomcat**: "HTTP Status 404" with Apache Tomcat version
- **Spring Boot**: "Whitelabel Error Page" with timestamp and status
- **Django**: "Page not found (404)" with debug info if DEBUG=True
- **Laravel**: Whoops/Ignition error page with stack trace
- **Express/Node.js**: "Cannot GET /path"
- **Flask**: "Not Found / The requested URL was not found"

### URL Patterns and Routing Conventions

URL structure reveals the underlying framework and routing approach.

```
# PHP
/index.php?page=about
/products.php?id=123&cat=electronics

# ASP.NET MVC
/Home/Index
/Products/Details/123

# ASP.NET Web Forms
/Default.aspx
/Products.aspx?id=123

# Django
/products/123/
/api/v1/products/

# Ruby on Rails
/products/123
/products/123/edit
/products/new

# Spring Boot
/api/products/123
/actuator/health

# WordPress
/wp-admin/
/?p=123
/2024/01/post-slug/

# Next.js / Nuxt.js
/_next/static/chunks/
/_nuxt/
/api/products (API routes)
```

### Build Tool Artifacts

Modern web applications leave traces of their build tooling.

```bash
# Check for webpack manifest
curl -s https://target.com/manifest.json
curl -s https://target.com/asset-manifest.json

# Vite manifest
curl -s https://target.com/.vite/manifest.json

# Next.js build manifest
curl -s https://target.com/_next/static/buildManifest.js
curl -s https://target.com/_next/static/chunks/webpack-*.js

# Source maps (if available)
curl -sI https://target.com/static/js/main.js.map

# Package information leaks
curl -s https://target.com/package.json
curl -s https://target.com/composer.json
curl -s https://target.com/Gemfile
```

### HTTP Response Behavior Analysis

How the server handles edge cases reveals its identity.

```bash
# Test URL encoding behavior
curl -sI "https://target.com/%00"           # Null byte handling
curl -sI "https://target.com/./../../etc/passwd"  # Path traversal normalization
curl -sI "https://target.com/index.php%00.jpg"    # Null byte injection

# Test case sensitivity (Linux vs Windows hosting)
curl -sI "https://target.com/INDEX.HTML"
curl -sI "https://target.com/index.html"

# Test trailing slash behavior
curl -sI "https://target.com/admin"
curl -sI "https://target.com/admin/"

# Test HTTP version behavior
curl -sI --http1.0 https://target.com
curl -sI --http2 https://target.com

# ETag format analysis
# Apache: "2a-5f1234abcdef"
# Nginx:  "5f1234ab-2a"
# IIS:    "0123456789abcdef:0"
curl -sI https://target.com/ | grep -i etag
```

### WAF Detection

Identifying WAFs is critical for tuning subsequent testing to avoid blocks.

```bash
# wafw00f automated detection
wafw00f https://target.com

# Manual WAF detection via response headers
curl -sI https://target.com | grep -iE "(x-sucuri|x-cdn|cf-ray|x-akamai|x-firewall|x-waf)"

# Trigger WAF with common attack patterns
curl -s "https://target.com/?id=1' OR 1=1--" -I
curl -s "https://target.com/?q=<script>alert(1)</script>" -I
curl -s "https://target.com/" -H "User-Agent: sqlmap/1.0" -I

# Check for WAF-specific behavior
# Cloudflare: 403 with "Attention Required!" page, CF-Ray header
# AWS WAF: 403 with "Request blocked" message
# Akamai: Reference ID in error page
# Imperva: VISID_INCAP cookies, 402/403 responses
# ModSecurity: 403 with "Forbidden" and sometimes rule IDs
```

### Burp Suite Integration

Burp Suite provides several built-in fingerprinting capabilities:

1. **Passive Scanning**: Automatically identifies technologies from response headers, cookies, and HTML during browsing
2. **HTTP History**: Filter by MIME type, status code, or search for specific headers
3. **Target Tab**: The site map accumulates all observed technologies
4. **Extensions**:
   - **Wappalyzer** (BApp Store): Comprehensive technology detection
   - **Software Vulnerability Scanner**: Maps detected versions to known CVEs
   - **Retire.js** (BApp Store): Identifies vulnerable JavaScript libraries
5. **Response Headers**: Right-click any request and select "Copy headers" for analysis

### Automated Tool Workflow

```bash
# WhatWeb - comprehensive fingerprinting
whatweb https://target.com -v
whatweb -a 3 https://target.com  # Aggressive mode

# Wappalyzer CLI
wappalyzer https://target.com

# BuiltWith (web-based)
# https://builtwith.com/target.com

# Combined fingerprinting pipeline
echo "target.com" | httpx -td -server -title -status-code -follow-redirects
```

## Detection & Mitigation Awareness

Technology fingerprinting is difficult to detect because it relies on analyzing normal HTTP responses. Defenders can reduce fingerprinting exposure by:

- **Removing version information**: Strip Server, X-Powered-By, X-AspNet-Version headers
- **Custom error pages**: Replace default framework error pages with generic ones
- **Cookie renaming**: Change default session cookie names (e.g., rename JSESSIONID)
- **Header hardening**: Add security headers, remove unnecessary headers
- **WAF configuration**: Some WAFs can strip technology-revealing headers

However, complete prevention is impractical. Cookie behavior, URL patterns, HTML structure, and JavaScript bundles all provide identification signals that cannot be fully hidden without breaking functionality. Testers should use multiple fingerprinting techniques to cross-validate findings.

## Cross-References

- [WAF Identification](../13-waf-and-filter-evasion/waf-identification.md)
- [Active Reconnaissance](active-recon.md)
- [Content Discovery](content-discovery.md)
- [JavaScript Analysis](javascript-analysis.md)

## References

- [OWASP WSTG: Fingerprint Web Application Framework](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/08-Fingerprint_Web_Application_Framework)
- [WhatWeb](https://github.com/urbanadventurer/WhatWeb)
- [Wappalyzer](https://www.wappalyzer.com/)
- [wafw00f](https://github.com/EnableSecurity/wafw00f)
- [httpx - Tech Detection](https://github.com/projectdiscovery/httpx)
- [BuiltWith](https://builtwith.com/)
