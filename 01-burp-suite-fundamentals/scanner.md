# Scanner

> **OWASP Mapping:** Tooling — supports multiple WSTG categories
> **Detection Risk:** High (active scanning generates significant traffic)
> **Impact Risk:** Medium (scan payloads may trigger application errors or data changes)

---

## Strategic Overview

Burp Scanner is the automated vulnerability detection engine within Burp Suite Professional. It combines a crawler that maps application structure with an auditor that tests for vulnerabilities. Understanding the distinction between passive and active scanning, and knowing how to configure scans appropriately, is the difference between useful results and overwhelming noise.

Scanner should complement manual testing, not replace it. Use passive scanning continuously during manual exploration, and targeted active scans against specific endpoints after understanding the application's behavior. Full crawl-and-audit scans work best as a final sweep after manual testing is complete.

## Technical Deep-Dive

### Active vs Passive Scanning

**Passive scanning:**
- Analyzes traffic that has already been proxied without sending additional requests
- Detects issues visible in existing responses: missing headers, insecure cookies, information disclosure, exposed email addresses, private IPs, mixed content
- Zero additional requests to the target; completely invisible to defenders
- Runs automatically on all proxied traffic by default
- High signal-to-noise ratio; findings are generally reliable

**Active scanning:**
- Sends modified requests with attack payloads to identify server-side vulnerabilities
- Tests for: SQL injection, XSS, command injection, path traversal, SSRF, XXE, template injection, and dozens more
- Generates significant traffic (hundreds to thousands of requests per insertion point)
- May cause application side effects (data modification, error states, email triggers)
- Must be used carefully against production systems

### Scan Configuration Profiles

Burp provides built-in scan configurations and supports custom profiles.

**Built-in configurations:**
- **Crawl and Audit (Balanced):** Default profile, good starting point
- **Crawl and Audit (Fast):** Reduced insertion points and fewer payloads; quicker but less thorough
- **Crawl and Audit (Thorough):** Maximum coverage; significantly more time and traffic
- **Audit only:** No crawling; tests only items already in the site map
- **Crawl only:** Maps the application without testing for vulnerabilities

**Custom scan configurations:**
- Create via Dashboard > New scan > Scan configuration > New
- Save and name configurations for reuse across engagements
- Key settings to customize:
  - Audit coverage: which vulnerability categories to test
  - Insertion point types: which parts of requests to fuzz
  - Handling of specific technologies (e.g., skip Java-specific tests against PHP apps)
  - Rate limiting and connection settings

**Recommended approach by engagement type:**

| Engagement | Configuration | Notes |
|---|---|---|
| Quick assessment | Fast audit, top-level pages only | 1-2 hours |
| Standard pentest | Balanced audit after manual mapping | 4-8 hours |
| Thorough review | Thorough audit with custom insertion points | 12-48 hours |
| API testing | Audit only on imported endpoints | Variable |
| Compliance scan | Balanced with specific checks enabled | Per standard |

### Scan Insertion Points

Insertion points define where Burp places attack payloads within requests. This is the most important scan configuration for balancing thoroughness against speed.

**Insertion point types:**
- **URL parameter values:** Query string parameters (`?id=FUZZ`)
- **Body parameter values:** POST body parameters (`username=FUZZ`)
- **Cookie values:** Cookie header values (`session=FUZZ`)
- **Parameter names:** Test parameter name itself for mass assignment
- **HTTP headers:** Selected headers (User-Agent, Referer, X-Forwarded-For)
- **URL path components:** Path segments (`/api/FUZZ/details`)
- **Entire body:** For XML/JSON injection testing
- **AMF parameters:** For Flash remoting (legacy)

**Attack insertion point refinement:**
- Skipping insertion points for static file extensions saves significant time
- Custom insertion point locations can be defined for non-standard parameter formats
- For JSON APIs, Burp automatically identifies nested JSON values as insertion points
- For XML requests, element values and attribute values are separate insertion points

### Live Scanning During Manual Testing

**Live passive scanning:**
- Enabled by default; results appear in the Issues panel as you browse
- No configuration needed; all proxied traffic is analyzed passively
- Review passive findings periodically during manual testing

**Live active scanning (manual trigger):**
- Right-click any request in proxy history or site map > "Actively scan this item"
- Alternatively, right-click > "Scan" for the full scan dialog with configuration options
- Use this to test specific requests you identified during manual exploration
- More efficient than full crawl-and-audit because you direct the scanner to interesting endpoints

**Scan workflow integration:**
1. Browse the application manually with passive scanning active
2. Review the site map for completeness
3. Identify high-value endpoints (login, file upload, search, admin panels)
4. Right-click > actively scan those specific endpoints
5. Run a full crawl-and-audit as a final sweep

### Crawl Settings

The crawler maps the application's structure before (or independent of) auditing.

**Key crawl settings:**
- **Maximum crawl depth:** How many link levels deep to follow (default: varies by config)
- **Maximum unique locations:** Limit total pages to crawl
- **Crawl strategy:** "Fastest" minimizes requests; "Most complete" explores more thoroughly
- **Login sequences:** Record login macros so the crawler can authenticate and reach protected content
- **Form submission:** Configure how the crawler handles forms (submit with default values, custom values, or skip)
- **Crawl limits:** Set maximum crawl time to prevent runaway scans

**Handling authentication during crawl:**
- Record a login macro via Settings > Sessions > Macros
- Add the macro to session handling rules
- The crawler will re-authenticate when sessions expire
- For applications with CSRF tokens, ensure macro extracts and replays them

**Crawl vs site map:**
- Crawling discovers new content the proxy has not seen
- For applications already mapped via manual browsing, "Audit only" on the existing site map is faster
- Crawling may trigger unintended actions (form submissions, state changes); review crawl configuration carefully

### Issue Definitions and Severity Mapping

Burp categorizes findings by severity and confidence.

**Severity levels:**
- **High:** Exploitable vulnerabilities (SQLi, XSS, command injection, path traversal)
- **Medium:** Significant issues requiring attention (CSRF, open redirect, clickjacking)
- **Low:** Minor issues (missing headers, verbose errors, cookie without Secure flag)
- **Information:** Observations without direct security impact (technology detection, email addresses)

**Confidence levels:**
- **Certain:** Burp has strong evidence (e.g., reflected payload in response, error-based SQLi confirmation)
- **Firm:** Likely a true finding based on behavioral analysis
- **Tentative:** Possible finding requiring manual verification

**Severity + Confidence triage matrix:**
- High/Certain: Investigate immediately, likely exploitable
- High/Tentative: Verify manually before reporting
- Medium/Firm: Include in report with appropriate context
- Low/Information: Include as informational unless client scope excludes them
- Information/Tentative: Review briefly, often noise

### False Positive Identification and Triage

Active scanning produces false positives. Efficient triage is a core skill.

**Common false positive patterns:**
- XSS reported in JSON responses without HTML rendering context
- SQLi reported based on generic error messages unrelated to database errors
- Path traversal reported when the application returns different content for any invalid path
- CSRF on endpoints that do not perform state-changing actions

**Triage workflow:**
1. Sort findings by severity and confidence
2. Start with High/Certain findings (lowest false positive rate)
3. For each finding, open the advisory and review the request/response pair
4. Send the request to Repeater and verify manually
5. Mark false positives with "False positive" status to track your triage progress
6. Use "Audit items" view to see untriaged findings

**Reducing false positives:**
- Use targeted scan configurations that match the application technology
- Scan individual requests manually rather than broad crawl-and-audit
- Custom scan checks via BChecks can replace generic checks with application-specific logic

### Scan Queue Management

**Monitoring scans:**
- Dashboard shows active scans with progress indicators
- View per-scan metrics: items queued, requests made, issues found
- Scan audit log shows individual insertion point testing progress

**Resource allocation:**
- Configure maximum concurrent requests per scan
- Use resource pools to limit total bandwidth across multiple scans
- Pause and resume scans as needed
- Lower scan speed for production systems to avoid performance impact

**Multiple simultaneous scans:**
- Each scan runs independently with its own configuration
- Be cautious of total request volume when running parallel scans
- Assign different resource pools to different scans to control priority

### Reporting from Scanner Results

**Export options:**
- Right-click issues > Report selected issues
- Report formats: HTML, XML
- HTML reports are suitable for client delivery with customization
- XML reports support integration with vulnerability management platforms

**Report customization:**
- Select which severity levels to include
- Add executive summary text
- Include request/response pairs as evidence
- Customize report template for branding

**Integration with manual findings:**
- Scanner reports cover automated findings only
- Combine with manual testing notes for complete engagement reporting
- Export XML for import into tools like Dradis, PlexTrac, or custom reporting frameworks

## Detection & Mitigation Awareness

Active scanning is highly visible to defenders:

- **Volume:** Hundreds to thousands of requests in rapid succession from a single IP
- **Payloads:** Scanning payloads contain recognizable attack strings (SQL keywords, script tags, path traversal sequences)
- **Error generation:** Malformed inputs trigger application errors and 500 responses at elevated rates
- **WAF signatures:** Most WAFs have signatures for common Burp scan payloads
- **Behavioral analysis:** Sequential parameter fuzzing across endpoints creates distinctive traffic patterns

**Minimizing detection during scanning:**
- Use resource pools to throttle request rate
- Scan during high-traffic periods to blend in
- Target specific endpoints rather than full crawl-and-audit
- Use passive scanning where active is unnecessary

## Cross-References

- [Setup and Configuration](setup-and-configuration.md)
- [Intruder](intruder.md)
- [Extensions Ecosystem](extensions-ecosystem.md) — ActiveScan++ extension
- [Automation and CI](automation-and-ci.md) — headless scanning
- [Content Discovery](../02-reconnaissance/content-discovery.md)

## References

- PortSwigger — Scanner Documentation: https://portswigger.net/burp/documentation/scanner
- PortSwigger — Scan Configurations: https://portswigger.net/burp/documentation/desktop/scanning/scan-configurations
- PortSwigger — Crawling: https://portswigger.net/burp/documentation/desktop/scanning/crawling
- PortSwigger — Issue Definitions: https://portswigger.net/burp/documentation/scanner/vulnerabilities-list
- PortSwigger — Reporting: https://portswigger.net/burp/documentation/desktop/scanning/reporting-results
