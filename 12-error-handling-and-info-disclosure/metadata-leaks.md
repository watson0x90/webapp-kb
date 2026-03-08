# Metadata Information Leakage

> **OWASP Mapping:** WSTG-INFO-02 — Fingerprint Web Server
> **OWASP Top 10:** A05:2021 — Security Misconfiguration
> **CWE:** CWE-200 — Exposure of Sensitive Information to an Unauthorized Actor
> **Detection Risk:** Low
> **Impact Risk:** Low

---

## Strategic Overview

Metadata leakage refers to the unintentional disclosure of technical information through HTTP headers, HTML content, configuration files, and application artifacts. While individual metadata disclosures are typically low impact, they form the reconnaissance foundation that enables higher-impact attacks. Knowing the exact web server version, framework, and plugin versions allows precise CVE targeting. Internal IP addresses and hostnames revealed through headers map the internal network. Hidden paths exposed in robots.txt or sitemaps identify attack surface that was intentionally obscured.

Metadata leakage is pervasive because it requires no active exploitation -- the information is freely served in normal HTTP responses. The attacker's detection risk is minimal since this reconnaissance consists entirely of standard HTTP requests.

The cumulative effect of metadata leakage is significant. A combination of server version, framework version, plugin versions, and internal network details creates a detailed target profile that dramatically reduces the effort required for subsequent attack phases.

## Technical Deep-Dive

### HTTP Response Header Analysis

#### Server Header

The `Server` header identifies the web server software and version:

```
Server: Apache/2.4.52 (Ubuntu)
Server: nginx/1.24.0
Server: Microsoft-IIS/10.0
Server: openresty/1.21.4.1
Server: Cloudflare
Server: AmazonS3
Server: gunicorn/20.1.0
Server: Kestrel
Server: LiteSpeed
```

Specific version numbers enable CVE lookups. For example, `Apache/2.4.49` is vulnerable to path traversal (CVE-2021-41773).

#### X-Powered-By Header

Reveals the backend technology and version:

```
X-Powered-By: PHP/8.1.2
X-Powered-By: ASP.NET
X-Powered-By: Express
X-Powered-By: Servlet/4.0
X-Powered-By: JSF/2.3
X-Powered-By: Phusion Passenger 6.0.14
X-Powered-By: PleskLin
```

#### ASP.NET Version Headers

```
X-AspNet-Version: 4.0.30319
X-AspNetMvc-Version: 5.2
X-Powered-By: ASP.NET
```

These headers pinpoint exact .NET framework versions for vulnerability research.

#### CMS and Framework Headers

```
X-Generator: WordPress 6.4.2
X-Generator: Drupal 10 (https://www.drupal.org)
X-Drupal-Cache: HIT
X-Drupal-Dynamic-Cache: MISS
X-WordPress-Cache: hit
X-Pingback: https://example.com/xmlrpc.php
X-Redirect-By: WordPress
X-Content-Type-Options: nosniff       -- Not a leak, but indicates security awareness
X-Frame-Options: SAMEORIGIN
```

#### Proxy and CDN Headers

```
X-Forwarded-For: 10.0.1.100          -- Internal IP address
X-Forwarded-Host: internal-app.corp
X-Real-IP: 192.168.1.50
Via: 1.1 proxy.internal.company.com
X-Cache: HIT from squid.internal
X-Varnish: 123456789
X-Backend-Server: web-prod-03.internal
CF-RAY: 7abc123-LAX                   -- Cloudflare data center
X-Amzn-RequestId: abc-123             -- AWS infrastructure
X-Azure-Ref: abc123                    -- Azure infrastructure
```

Internal IP addresses and hostnames in these headers reveal network topology.

#### Custom Application Headers

```
X-Request-Id: 550e8400-e29b-41d4-a716-446655440000
X-Correlation-Id: abc-123-def-456
X-Debug: true
X-Environment: staging
X-Build-Version: 2.4.1-rc3
X-Deployment-Id: deploy-20260308-143022
X-Node: worker-07
```

#### Security-Relevant Absent Headers

The absence of security headers is also a finding:
```
-- Missing headers to note:
Strict-Transport-Security          -- HSTS not enforced
Content-Security-Policy            -- No CSP
X-Content-Type-Options             -- MIME sniffing possible
X-Frame-Options                    -- Clickjacking possible
Referrer-Policy                    -- Referrer leakage
Permissions-Policy                 -- Browser feature policy
```

### HTML Meta Tags and Comments

**Generator Meta Tags:**
```html
<meta name="generator" content="WordPress 6.4.2" />
<meta name="generator" content="Joomla! 4.3 - Open Source Content Management" />
<meta name="generator" content="Drupal 10 (https://www.drupal.org)" />
<meta name="generator" content="Hugo 0.121.0" />
```

**HTML Comments Revealing Information:**
```html
<!-- Built by DevTeam, contact: dev@company.com -->
<!-- TODO: Remove hardcoded admin password before production -->
<!-- DEBUG: User authentication bypassed for testing -->
<!-- Server: web-prod-03.internal.company.com -->
<!-- Version: 3.2.1 (build 4567, commit abc123) -->
<!-- Last modified by john.developer on 2026-02-15 -->
```

**Conditional Comments and Debug Output:**
```html
<!-- BEGIN: debug output -->
<!-- DB Query: SELECT * FROM users WHERE id = 1 (0.003s) -->
<!-- Cache: MISS (key: user_profile_1) -->
<!-- END: debug output -->
```

### robots.txt Analysis

```
GET /robots.txt HTTP/1.1
```

robots.txt frequently reveals hidden or sensitive paths:
```
User-agent: *
Disallow: /admin/
Disallow: /internal/
Disallow: /api/v1/debug/
Disallow: /staging/
Disallow: /backup/
Disallow: /old-site/
Disallow: /wp-admin/
Disallow: /user/login
Disallow: /search?
Disallow: /cgi-bin/
Disallow: /private/
Disallow: /tmp/
Disallow: /*.sql$
Disallow: /*.bak$
```

Every `Disallow` entry is a potential target for further investigation.

### sitemap.xml Analysis

```
GET /sitemap.xml HTTP/1.1
GET /sitemap_index.xml HTTP/1.1
GET /sitemaps/sitemap-1.xml HTTP/1.1
```

Sitemaps expose URL structure including:
- Parameter patterns (`/product?id=123`)
- URL hierarchy revealing application structure
- Last modification dates indicating active development areas
- Priority values indicating important pages
- Content that may not be linked from the main site

### crossdomain.xml and clientaccesspolicy.xml

```
GET /crossdomain.xml HTTP/1.1
GET /clientaccesspolicy.xml HTTP/1.1
```

**Overly Permissive crossdomain.xml:**
```xml
<?xml version="1.0"?>
<cross-domain-policy>
  <allow-access-from domain="*" />
</cross-domain-policy>
```

This allows any domain to make cross-origin requests to the application (relevant for Flash/Silverlight, less common now but still found).

### EXIF Data in Images

Images uploaded to or served by the application may contain EXIF metadata:

```bash
exiftool image.jpg
```

EXIF data can reveal:
- GPS coordinates (location of photo capture)
- Camera model and serial number
- Software used for editing (e.g., Adobe Photoshop version)
- Author name, copyright information
- Timestamps (original creation date)
- Thumbnail images (may contain pre-crop content)

**Automated EXIF Extraction from Web Applications:**
```bash
# Download all images and extract EXIF
wget -r -A "*.jpg,*.jpeg,*.png,*.gif,*.tiff" https://target.com/
exiftool -r ./target.com/ | grep -i "gps\|author\|software\|comment"
```

### API Response Metadata

API responses often leak information through metadata fields:

**Pagination Revealing Data Scale:**
```json
{
  "data": [...],
  "meta": {
    "total": 45892,
    "page": 1,
    "per_page": 20,
    "total_pages": 2295
  }
}
```

**Internal IDs and Enumeration:**
```json
{
  "user": {
    "id": 1547,
    "uuid": "550e8400-e29b-41d4-a716-446655440000",
    "internal_id": "USR-1547",
    "created_at": "2024-01-15T10:30:00Z"
  }
}
```

Sequential integer IDs enable user enumeration. Timestamps reveal account creation patterns.

**Error Responses with Internal Details:**
```json
{
  "error": "User not found",
  "debug": {
    "query": "SELECT * FROM users WHERE email = 'test@test.com'",
    "server": "api-node-03.internal",
    "cache_status": "miss"
  }
}
```

### Email Headers from Application Emails

Emails sent by the web application (registration confirmations, password resets) contain headers revealing internal infrastructure:

```
Received: from mail-internal.company.com (10.0.1.25) by mx.company.com
X-Mailer: PHPMailer 6.8.0 (https://github.com/PHPMailer/PHPMailer)
X-Originating-IP: 10.0.1.100
Message-ID: <abc123@web-prod-03.internal.company.com>
```

Key information: internal mail server IPs, application server hostnames, mail library versions.

### Other Metadata Sources

**humans.txt:**
```
GET /humans.txt HTTP/1.1
-- May list developer names, technologies used, team structure
```

**security.txt:**
```
GET /.well-known/security.txt HTTP/1.1
-- Contact information, PGP keys, security policies
```

**Web Application Manifest:**
```
GET /manifest.json HTTP/1.1
GET /manifest.webmanifest HTTP/1.1
-- Application name, scope, start URL
```

## Detection & Mitigation Awareness

**Burp Suite Techniques:**
- Passive Scanner automatically identifies technology disclosure headers
- Target > Site Map > right-click > Engagement Tools > "Find Comments" (finds HTML comments)
- Scanner > Issues: "Information disclosure" category
- Response analysis: search for internal IP patterns (`10\.`, `192\.168\.`, `172\.(1[6-9]|2[0-9]|3[01])\.`)
- Proxy > HTTP History: sort by response headers to identify technology patterns

**Detection Indicators:**
- High volume of requests to metadata files (robots.txt, sitemap.xml, crossdomain.xml) from single source
- Requests for security.txt, humans.txt, and other informational files in sequence
- Systematic image downloading (EXIF harvesting)

**Common Mitigations to Verify:**
- Server header removal or genericization (`ServerTokens Prod` in Apache, `server_tokens off` in nginx)
- Removal of `X-Powered-By` header (`Header unset X-Powered-By` in Apache, `app.disable('x-powered-by')` in Express)
- Removal of version-specific headers (`X-AspNet-Version`, `X-AspNetMvc-Version`)
- HTML comment stripping in production builds
- EXIF stripping on image upload (using libraries like `Pillow` or `ImageMagick`)
- Meaningful but non-revealing robots.txt (avoiding disclosure of sensitive paths)
- Security headers implementation (HSTS, CSP, X-Content-Type-Options, X-Frame-Options)

## Cross-References

- [Technology Fingerprinting](../02-reconnaissance/technology-fingerprinting.md) - Detailed fingerprinting using metadata
- [Content Discovery](../02-reconnaissance/content-discovery.md) - Finding metadata files
- [Verbose Errors](verbose-errors.md) - Error pages as metadata source
- [Source Code Exposure](source-code-exposure.md) - Configuration files containing metadata

## References

- OWASP Testing Guide: Fingerprint Web Server (WSTG-INFO-02)
- OWASP Testing Guide: Review Webserver Metafiles for Information Leakage (WSTG-INFO-03)
- CWE-200: Exposure of Sensitive Information to an Unauthorized Actor
- SecurityHeaders.com: HTTP Security Header Analysis
- ExifTool: https://exiftool.org/
- Mozilla Observatory: HTTP Security Header Scoring
