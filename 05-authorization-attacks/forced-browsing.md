# Forced Browsing

> **OWASP Mapping:** WSTG-ATHZ-03 — Testing for Forced Browsing
> **OWASP Top 10:** A01:2021 — Broken Access Control
> **CWE:** CWE-425 — Direct Request (Forced Browsing)
> **Detection Risk:** Low
> **Impact Risk:** Medium

---

## Strategic Overview

Forced browsing is the practice of accessing application resources by directly requesting URLs that are not referenced or linked in the application's navigation. The attacker bypasses the intended application workflow and directly requests pages, files, or endpoints that the developer assumed would remain hidden because no link points to them.

This vulnerability exploits a fundamental security misconception: that unlisted resources are undiscoverable. In practice, predictable naming conventions, backup files, default installation paths, and common framework endpoints make many "hidden" resources trivially discoverable through wordlist-based enumeration.

The detection risk is Low because directory and file brute-forcing generates high volumes of 404 responses, which are normal web traffic. Only unusually aggressive scanning rates or signature-based detection of common wordlists may trigger alerts.

---

## Technical Deep-Dive

### Backup File Access

Developers and editors frequently create backup copies of files that remain accessible on the web server.

**Common backup file extensions to test:**
```
/config.php.bak
/config.php.old
/config.php.swp
/config.php~
/config.php.orig
/config.php.save
/config.php.1
/web.config.bak
/.env.bak
/.env.old
/settings.py.bak
/application.yml.bak
/database.yml.old
```

**Source code exposure via backup files:**
```
/index.php.bak    → May contain database credentials
/.env.backup      → Environment variables with API keys
/wp-config.php~   → WordPress database credentials
/appsettings.json.bak → .NET configuration with connection strings
```

**Burp Intruder setup for backup file discovery:**
1. Take a known file path (e.g., `/config.php`)
2. Send to Intruder with the extension as the payload position: `/config.php{EXT}`
3. Payload list: `.bak`, `.old`, `.swp`, `~`, `.orig`, `.save`, `.1`, `.2`, `.tmp`, `.copy`
4. Filter results by status code (200, 403) and response length

**Editor temporary files:**
```
/.config.php.swp       (Vim swap file)
/._config.php          (macOS resource fork)
/.#config.php          (Emacs lock file)
/config.php.un~        (Vim undo file)
```

### Admin Panel Discovery

**Common admin panel paths:**
```
/admin
/admin/
/administrator
/admin-panel
/wp-admin
/wp-login.php
/dashboard
/manage
/management
/controlpanel
/cp
/backend
/portal
/cms
/siteadmin
/webadmin
/admin.php
/admin.html
/login/admin
/auth/admin
```

**Framework-specific admin paths:**
```
# Django
/admin/
/djadmin/
/__debug__/

# Laravel
/nova
/horizon
/telescope

# Spring Boot
/actuator
/actuator/env
/actuator/health
/actuator/mappings
/actuator/beans
/actuator/configprops

# Node.js / Express
/status
/healthcheck

# Ruby on Rails
/rails/info
/rails/mailers
/sidekiq
```

**Testing technique:** Use a known admin wordlist (SecLists: Discovery/Web-Content/raft-medium-directories.txt) and filter for non-404 responses.

### Debug and Diagnostic Pages

Debug pages often expose sensitive configuration, stack traces, and database information.

**Common debug endpoints:**
```
/debug
/debug/vars
/debug/pprof        (Go pprof)
/phpinfo.php
/info.php
/server-info        (Apache)
/server-status      (Apache)
/.env
/elmah.axd          (.NET error logging)
/trace.axd          (.NET tracing)
/swagger-ui/
/swagger-ui.html
/api-docs
/graphql/playground
/graphql/graphiql
/api/docs
/redoc
/druid/index.html   (Alibaba Druid monitor)
```

**Spring Boot Actuator — high-value targets:**
```
/actuator/env           → Environment variables (may contain secrets)
/actuator/configprops   → Configuration properties
/actuator/heapdump      → JVM heap dump (extract secrets from memory)
/actuator/mappings      → All registered URL mappings
/actuator/beans         → All Spring beans and dependencies
/actuator/loggers       → Logger configuration (may allow changing log levels)
/actuator/threaddump    → Thread dump for analysis
```

The `/actuator/heapdump` endpoint is particularly dangerous as the heap dump can be analyzed to extract database credentials, API keys, and session tokens from application memory.

### Unlinked but Accessible Content

Applications may contain pages that were once linked but have since been removed from navigation.

**Strategies for finding unlinked content:**
1. Check Wayback Machine (web.archive.org) for historical site maps
2. Examine robots.txt for disallowed paths (these often point to existing content)
3. Search sitemap.xml for unlisted pages
4. Review HTML source for commented-out links
5. Check JavaScript bundles for route definitions

**robots.txt as a discovery guide:**
```
# robots.txt
User-agent: *
Disallow: /internal/
Disallow: /staging/
Disallow: /api/v2-beta/
Disallow: /admin/reports/
Disallow: /old-portal/
```

Every disallowed path is a candidate for forced browsing.

### Predictable Resource Naming Patterns

When applications use predictable naming conventions for generated resources, attackers can enumerate them.

**Sequential file naming:**
```
/reports/report_001.pdf
/reports/report_002.pdf
/reports/report_003.pdf
...
/exports/data_2025_01.csv
/exports/data_2025_02.csv
```

**Date-based naming:**
```
/backups/db_20250307.sql
/logs/app_2025-03-07.log
/archives/monthly_202502.zip
```

**User-based naming:**
```
/uploads/user_4821/documents/
/profiles/john.doe/
/home/admin/
```

**Burp Intruder for sequential enumeration:**
1. Identify the naming pattern from one known resource
2. Configure Intruder with a Numbers payload matching the pattern
3. For date-based names, use a Dates payload generator
4. Monitor for 200 OK responses indicating accessible files

### API Documentation Endpoints in Production

Developers frequently leave API documentation accessible in production environments.

```
/swagger-ui/
/swagger-ui.html
/swagger-ui/index.html
/api-docs
/api-docs/v1
/v1/api-docs
/v2/api-docs
/v3/api-docs
/openapi.json
/openapi.yaml
/swagger.json
/swagger.yaml
/docs
/redoc
/graphql
/graphql/playground
/graphql/graphiql
/graphql/altair
```

API documentation reveals the complete endpoint inventory, parameter structures, and authentication requirements. This provides a comprehensive map for further testing.

### Testing for Directory Listing

When directory listing is enabled, browsing to a directory path returns its contents.

**Test approach:**
```
GET /uploads/
GET /images/
GET /static/
GET /assets/
GET /files/
GET /downloads/
GET /media/
GET /backup/
GET /temp/
GET /data/
GET /logs/
```

A response containing file listing HTML or a JSON array of filenames confirms directory listing.

**Common indicators of directory listing:**
- Page title: "Index of /uploads/"
- Apache default directory listing HTML
- Nginx autoindex response
- IIS directory browsing enabled

### Burp Content Discovery Tool

Burp Suite Professional includes a built-in content discovery feature.

**Setup and usage:**
1. Right-click the target in the site map → "Discover content"
2. Configure the scan:
   - **Built-in wordlists:** Choose from short, medium, or long directory/file lists
   - **Custom wordlist:** Add application-specific terms (product names, known endpoints)
   - **File extensions:** Configure based on the technology stack (.php, .asp, .jsp, .py)
   - **Discovery recursion:** Set depth for recursive directory discovery
3. Review discovered content in the site map
4. Focus on non-404 responses, particularly 200 and 403 (forbidden means exists but restricted)

**Intruder for path brute-forcing (alternative approach):**
1. Configure request: `GET /FUZZ HTTP/1.1`
2. Payload: SecLists directory wordlist
3. Add Payload Processing: Prefix with `/` if needed
4. Filter results by status code and response length
5. Recursively test discovered directories

### Technology-Specific Forced Browsing Targets

**.NET applications:**
```
/web.config
/Global.asax
/elmah.axd
/trace.axd
/bin/
/App_Data/
```

**PHP applications:**
```
/phpinfo.php
/info.php
/.htaccess
/composer.json
/composer.lock
/vendor/
```

**Java applications:**
```
/WEB-INF/web.xml
/META-INF/
/manager/html (Tomcat)
/jmx-console (JBoss)
/web-console (JBoss)
/invoker/JMXInvokerServlet
```

**Node.js applications:**
```
/package.json
/package-lock.json
/node_modules/
/.npmrc
/server.js
/app.js
```

---

## Detection & Mitigation Awareness

### What Defenders Implement

- **Deny-by-default access control:** Only explicitly mapped routes are accessible; all other paths return 404.
- **Custom 404 pages:** Generic error pages that do not leak path existence information.
- **Removal of backup files from web root:** CI/CD pipelines that deploy only production files.
- **Disabling directory listing:** Web server configuration to prevent file enumeration.
- **WAF rules:** Signature-based detection of common forced browsing wordlists and patterns.
- **Rate limiting on 404 responses:** Excessive 404 generation may indicate brute-forcing.
- **Removing debug endpoints in production:** Build processes that strip debug routes.

### Testing Considerations

- Forced browsing generates significant traffic volume. Throttle requests to avoid overwhelming the target or triggering rate limits.
- Start with smaller, targeted wordlists based on the identified technology stack before resorting to large generic lists.
- A 403 Forbidden response is a significant finding — it confirms the resource exists. Document it and explore bypass techniques.
- Check response bodies for all status codes — some applications return 200 with a custom "not found" page.
- Use response length comparisons to filter false positives when the application returns 200 for all paths.

---

## Cross-References

- [Content Discovery](../02-reconnaissance/content-discovery.md) — Broader content discovery methodology and tools
- [Debug Endpoints](../12-error-handling-and-info-disclosure/debug-endpoints.md) — Detailed testing of debug and diagnostic endpoints
- [Privilege Escalation](privilege-escalation.md) — Accessing discovered admin endpoints
- [IDOR](idor.md) — Direct object reference testing for discovered resources

---

## References

- OWASP WSTG — Testing for Forced Browsing (WSTG-ATHZ-03)
- OWASP Top 10 2021 — A01: Broken Access Control
- CWE-425: Direct Request (Forced Browsing)
- SecLists Discovery Wordlists — https://github.com/danielmiessler/SecLists
- Burp Suite Content Discovery — PortSwigger Documentation
- Spring Boot Actuator Security — https://docs.spring.io/spring-boot/docs/current/reference/html/actuator.html
