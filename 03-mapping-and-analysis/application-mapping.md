# Application Mapping

> **OWASP Mapping:** WSTG-INFO-06 — Identify Application Entry Points
> **OWASP Top 10:** N/A (Reconnaissance Phase)
> **CWE:** N/A
> **Detection Risk:** Low
> **Impact Risk:** Low

---

## Strategic Overview

Application mapping is the foundational step that transforms a black-box target into a structured understanding of functionality, entry points, and data flows. Without a thorough map, testers miss hidden functionality, overlook state transitions, and fail to identify the most critical attack surface. A complete application map directly determines the quality of every subsequent testing phase.

Real-world engagements consistently show that the most impactful vulnerabilities live in overlooked functionality: admin panels exposed without authentication, legacy API endpoints still active, or multi-step workflows with broken state validation. Investing time in mapping pays dividends across the entire assessment.

## Technical Deep-Dive

### Manual Browsing Strategy

Manual browsing serves two purposes: understanding the application as a user would, and identifying functionality that automated tools miss (JavaScript-rendered content, conditional UI elements, role-gated features).

**Systematic Approach:**
1. Start at the root and follow every link methodically
2. Record each unique URL path, parameter, and form
3. Note JavaScript-triggered navigation (single-page application routes)
4. Submit forms with test data and observe responses
5. Track state changes (login, cart additions, workflow progression)

**Exploratory Approach:**
1. Use the application as an end user would for each business function
2. Focus on understanding intended workflows before looking for flaws
3. Note unusual behaviors, error messages, and redirects
4. Attempt actions out of sequence to identify state dependencies

**Practical workflow:**
```
# Proxy all traffic through Burp (127.0.0.1:8080)
# Browse every visible link, submit every form
# Toggle JavaScript on/off to see server-rendered vs client-rendered content
# Check mobile vs desktop views (different functionality may be exposed)
```

### Automated Spidering and Crawling

Automated crawlers complement manual browsing but have significant limitations with modern JavaScript-heavy applications.

**Burp Suite Crawler Configuration:**
1. Navigate to Dashboard > New Scan > Crawl
2. Set crawl strategy: "Fastest" for broad discovery, "More complete" for thorough coverage
3. Configure login credentials if authenticated crawling is needed
4. Set maximum crawl depth (recommended: 8-12 for most applications)
5. Configure scope to prevent crawling external domains

**Considerations:**
- Crawlers may trigger destructive actions (delete operations, purchases)
- Logout links will terminate authenticated sessions mid-crawl
- CAPTCHAs and rate limiting will block automated crawling
- Single-page applications require browser-based crawling (headless Chrome)

```bash
# Headless Chrome crawling for SPA applications
# Using gospider for fast crawling
gospider -s https://target.com -d 3 -c 5 --other-source --include-subs -o output/

# Using hakrawler for quick discovery
echo "https://target.com" | hakrawler -d 3 -insecure

# Katana for modern JavaScript-aware crawling
katana -u https://target.com -d 5 -jc -kf all -o katana-output.txt
```

### Sitemap.xml Analysis

The sitemap.xml file provides a developer-intended view of the application structure. Comparing it against the actual discovered sitemap reveals discrepancies.

```bash
# Fetch and parse sitemap
curl -s https://target.com/sitemap.xml | xmllint --format -

# Check for sitemap index files
curl -s https://target.com/sitemap_index.xml
curl -s https://target.com/sitemaps/sitemap.xml

# Extract all URLs from sitemap
curl -s https://target.com/sitemap.xml | grep -oP '<loc>\K[^<]+'

# Compare sitemap URLs against crawled URLs
comm -23 <(sort sitemap-urls.txt) <(sort crawled-urls.txt) > in-sitemap-not-crawled.txt
comm -13 <(sort sitemap-urls.txt) <(sort crawled-urls.txt) > crawled-not-in-sitemap.txt
```

**What to look for:**
- URLs in the sitemap that were not discovered by crawling (hidden or delinked pages)
- URLs discovered by crawling that are absent from the sitemap (potentially sensitive)
- Staging or development paths accidentally included in production sitemaps
- API endpoints referenced in the sitemap

### Functional Flow Mapping

Document each major user journey as a sequence of requests and responses, noting state transitions and dependencies.

**Key flows to map:**
1. **Authentication flow:** Registration, login, password reset, MFA enrollment
2. **Authorization transitions:** Anonymous to authenticated, user to admin
3. **Transaction flows:** Shopping cart, checkout, payment processing
4. **Data lifecycle:** Create, read, update, delete operations for each entity
5. **File operations:** Upload, download, preview, delete

**Mapping format:**
```
[Registration Flow]
1. GET /register              -> Registration form
2. POST /register             -> Submit user details (name, email, password)
3. GET /verify?token=xxx      -> Email verification link
4. POST /verify               -> Account activation
5. 302 -> /login              -> Redirect to login

State: Anonymous -> Unverified -> Verified User
Dependencies: Email delivery, token validity (check expiration)
```

### Role-Based Functionality Mapping

Map functionality accessible to each role to identify privilege escalation opportunities.

| Function | Anonymous | User | Admin | API |
|----------|-----------|------|-------|-----|
| View products | Yes | Yes | Yes | Yes |
| Place order | No | Yes | Yes | Yes |
| View all orders | No | No | Yes | Yes (with API key) |
| User management | No | No | Yes | No |
| Export data | No | No | Yes | No |
| API key generation | No | Yes | Yes | N/A |

**Process:**
1. Map all functionality as an unauthenticated user
2. Register a standard user account and map additional functionality
3. If admin credentials are provided, map admin-only functionality
4. Document each role's accessible endpoints, noting overlaps and gaps
5. Test lower-privilege access to higher-privilege endpoints

### Multi-Step Process Identification

Identify all processes that span multiple HTTP requests, as these often contain logic flaws.

**Common multi-step processes:**
- User registration (form submission, email verification, profile completion)
- Password reset (request, token delivery, new password submission)
- Checkout (cart, shipping, payment, confirmation)
- File upload with processing (upload, preview, confirm)
- Account deletion (request, confirmation, grace period)

**What to document:**
- The expected sequence of requests
- Which parameters carry state between steps
- Whether steps can be skipped or reordered
- Token/nonce usage between steps
- Error handling at each step

### File and Directory Structure Analysis

```bash
# Use dirsearch for structure discovery
dirsearch -u https://target.com -e php,asp,aspx,jsp,html,js -t 50

# Identify common directory patterns
# /api/, /admin/, /internal/, /debug/, /test/, /staging/
# /uploads/, /static/, /assets/, /media/, /backup/

# Check robots.txt for disallowed paths
curl -s https://target.com/robots.txt
```

### Identifying Entry Points

For each mapped function, document:
- **URL and HTTP method**
- **Parameters:** Query string, POST body, JSON fields, path parameters
- **Headers:** Custom headers, cookies, authorization tokens
- **Content types accepted:** application/json, multipart/form-data, application/xml
- **Authentication requirements:** None, session cookie, Bearer token, API key
- **Response format:** HTML, JSON, XML, file download

### Burp Suite Workflow: Building a Complete Application Map

**Step 1: Configure Scope**
1. Target > Scope > Add target domain
2. Set scope to include subdomains if relevant
3. Exclude logout URLs, external domains, and known destructive endpoints

**Step 2: Manual Browsing Phase**
1. Browse all visible functionality with Burp proxy active
2. Target > Site map will populate automatically
3. Right-click discovered items > "Add to scope" as needed

**Step 3: Automated Crawl**
1. Right-click target in Site map > "Scan" or "Crawl"
2. Review crawl configuration (login handling, crawl depth)
3. Monitor Dashboard for crawl progress

**Step 4: Site Map Analysis**
1. Target > Site map > Filter to show only in-scope items
2. Sort by response codes to identify interesting 403/401 responses
3. Use "Compare site maps" to diff authenticated vs unauthenticated views
4. Highlight and annotate interesting endpoints with comments and colors

**Step 5: Documentation**
1. Right-click Site map > "Copy URLs in this host" for a complete URL list
2. Export site map items for offline analysis
3. Use "Issues" panel to note findings during mapping

## Detection & Mitigation Awareness

Application mapping generates relatively benign traffic. Defenders may notice:
- Rapid sequential requests to many different paths (automated crawling)
- Requests to common discovery paths (/admin, /debug, /backup)
- User-agent strings associated with security tools
- Unusual browsing patterns (visiting every link without reading content)

**Mitigation considerations:**
- Rate limiting reduces crawl speed but does not prevent mapping
- WAFs may block known scanner user-agents (easily bypassed)
- Disabling directory listings reduces passive information exposure
- Removing sitemap.xml entries for internal paths reduces exposure

## Cross-References

- [Content Discovery](../02-reconnaissance/content-discovery.md)
- [Attack Surface Identification](attack-surface-identification.md)

## References

- OWASP WSTG: Identify Application Entry Points (WSTG-INFO-06)
- Burp Suite Documentation: Target Site Map
- Burp Suite Documentation: Crawl Configuration
- OWASP Testing Guide v4.2: Information Gathering
- PortSwigger Web Security Academy: Information Gathering
