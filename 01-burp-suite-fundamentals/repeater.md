# Repeater

> **OWASP Mapping:** Tooling — supports multiple WSTG categories
> **Detection Risk:** Low to Medium (individual requests, manual pace)
> **Impact Risk:** Varies by payload (can be Critical if exploiting vulnerabilities manually)

---

## Strategic Overview

Repeater is the manual testing workhorse of Burp Suite. It allows sending individual HTTP requests, modifying them freely, and inspecting responses in detail. Where Intruder automates at scale, Repeater provides the precision needed for confirming vulnerabilities, understanding application behavior, and crafting complex exploits.

The typical workflow involves discovering an interesting request in proxy history or the site map, sending it to Repeater, and methodically modifying parameters to test for vulnerabilities. Repeater's strength is its immediacy: change a value, send, observe the response, iterate. Most confirmed vulnerability evidence in penetration test reports originates from Repeater interactions.

## Technical Deep-Dive

### Send to Repeater Workflow

**Sending requests:**
- Right-click any request in Proxy History, Site Map, Intruder results, or Scanner issues > Send to Repeater (or press Ctrl+R)
- The request opens in a new Repeater tab with the full request pre-populated
- Multiple requests can be sent to Repeater; each gets its own tab
- Tabs are named by default with the request number; rename them for clarity

**Organizing tabs:**
- Double-click the tab name to rename (e.g., "SQLi - search", "Auth - admin check")
- Color-code tabs by dragging or right-clicking for visual grouping
- Tabs persist in the project file across sessions
- Use Repeater groups (2024+) to organize related tabs into collapsible sections

### Manual Request Modification

**Editing requests:**
- Modify any part of the request: method, URL, headers, body
- The Inspector panel (right side) provides structured editing of parameters, cookies, and headers without touching raw text
- Switch between Pretty, Raw, and Hex views
- Use the search function within the request/response panel to locate specific strings

**Modification tips:**
- Change HTTP method (GET to POST, or vice versa) to test method-based access control
- Add, remove, or modify headers to test header-based logic
- Modify Content-Type to test parser differentials (e.g., `application/json` to `application/x-www-form-urlencoded`)
- Edit URL path segments directly for path-based testing
- The Inspector automatically parses and lets you edit query parameters, body parameters, and cookies as key-value pairs

### Response Analysis

**Response views:**
- **Pretty:** Formatted, syntax-highlighted view (HTML, JSON, XML)
- **Raw:** Unformatted response as received from the server
- **Hex:** Hexadecimal representation for binary content analysis
- **Render:** Browser-like rendering of HTML responses (useful for visual verification of XSS)

**Response analysis features:**
- Search within responses (Ctrl+F) for specific strings
- Response timing is displayed, useful for time-based injection detection
- Response size (bytes) helps identify behavioral differences
- Status code and response headers are immediately visible
- The Inspector panel parses response headers, cookies, and other structured data

### Multiple Tabs for Comparison Testing

A key Repeater workflow is maintaining multiple tabs to compare behavior across different inputs.

**Comparison patterns:**
- Tab 1: legitimate request (baseline)
- Tab 2: same request with injected payload
- Compare response lengths, status codes, timing, and content differences
- Use Comparer (right-click response > "Send to Comparer") for detailed diff analysis

**Authorization testing pattern:**
1. Tab "Admin": request with admin session cookie
2. Tab "User": same request with regular user session cookie
3. Tab "Unauth": same request with no session cookie
4. Compare responses to identify authorization failures

**Version comparison:**
- Test the same endpoint with different API versions
- Compare responses between HTTP/1.1 and HTTP/2
- Test same functionality with different Content-Type headers

### Following Redirects

**Redirect configuration:**
- Toggle "Follow redirections" in the Repeater tab's settings (gear icon or dropdown)
- Options: Never, On-site only, In-scope only, Always
- Default is "Never" — this is usually best for manual testing because you can see the redirect response itself

**When to follow redirects:**
- Testing the final rendered page after a redirect chain
- Confirming successful login (which typically redirects to a dashboard)
- Following OAuth authorization code flows

**When to not follow redirects:**
- Testing for open redirect vulnerabilities (you need to see the Location header)
- Analyzing intermediate responses in multi-step flows
- Testing for header injection in redirect responses

### Using Repeater for SQL Injection Manual Testing

**Step-by-step workflow:**

1. **Identify injection point:** Send the original request with normal values
2. **Test for errors:** Append a single quote (`'`) or similar SQL metacharacter
   - Observe: does the response change? Error message? Different status code?
3. **Confirm injection:** Use boolean-based tests
   - `' OR 1=1--` vs `' OR 1=2--` — compare response lengths
   - `' AND 'a'='a` vs `' AND 'a'='b` — compare behavior
4. **Determine database type:** Use database-specific syntax
   - `' AND @@version--` (MSSQL)
   - `' AND version()--` (MySQL)
   - `' UNION SELECT NULL, banner FROM v$version--` (Oracle)
5. **Extract data:** Build UNION SELECT queries incrementally
   - First determine column count: `ORDER BY 1--`, `ORDER BY 2--`, etc.
   - Then identify output columns: `UNION SELECT NULL, 'test', NULL--`
   - Finally extract data: `UNION SELECT username, password, NULL FROM users--`
6. **Time-based blind:** Use `WAITFOR DELAY '0:0:5'` (MSSQL) or `SLEEP(5)` (MySQL)
   - Monitor Repeater's response timer to detect delays
   - Build character-by-character extraction queries

**Tab organization for SQLi testing:**
- Tab "Baseline": original request
- Tab "Error test": single quote injection
- Tab "Boolean TRUE": `OR 1=1` variant
- Tab "Boolean FALSE": `OR 1=2` variant
- Tab "UNION": data extraction query
- Compare across tabs to confirm injection

### Using Repeater for Authentication Bypass Testing

**Common tests:**

1. **Parameter manipulation:**
   - Change `user_id=123` to `user_id=1` (admin accounts often have low IDs)
   - Add `admin=true` or `role=admin` parameters
   - Modify JSON bodies: `"isAdmin": false` to `"isAdmin": true`

2. **Header manipulation:**
   - Add `X-Forwarded-For: 127.0.0.1` to bypass IP restrictions
   - Add `X-Original-URL: /admin` for path-based authentication bypass
   - Modify `Referer` header to bypass referrer checks

3. **Token manipulation:**
   - Remove the session cookie entirely to test for unauthenticated access
   - Replace session tokens with tokens from other user sessions
   - Modify JWT claims (use JWT Editor extension for structured editing)
   - Test expired or malformed tokens

4. **Method switching:**
   - Change POST to GET (or PUT, DELETE, PATCH)
   - Some access controls only check specific HTTP methods
   - Try `HEAD` method — some applications process the request but return no body

### Repeater Groups

Introduced in recent Burp versions, Repeater groups organize related tabs.

**Usage:**
- Create a group for each test category (SQLi, Auth, IDOR, XSS)
- Drag tabs between groups
- Collapse groups to reduce visual clutter
- Groups persist in the project file

**Recommended group structure for a pentest:**
- "Recon" — interesting responses, technology fingerprints
- "Authentication" — login, registration, password reset requests
- "Authorization" — privilege escalation, IDOR test pairs
- "Injection" — SQLi, XSS, command injection test pairs
- "Business Logic" — workflow manipulation, race conditions

### HTTP/2 and Protocol Testing

**HTTP/2 in Repeater:**
- Toggle HTTP/2 via the protocol selector in the request panel (dropdown near the Send button)
- HTTP/2 introduces new attack vectors: request smuggling via H2.CL or H2.TE desync
- Some vulnerabilities only manifest under HTTP/2 (e.g., header name/value differences between HTTP/1.1 and HTTP/2)

**Protocol testing workflow:**
- Send the same request over HTTP/1.1 and HTTP/2, compare responses
- Test for HTTP/2-specific smuggling by crafting requests with pseudo-headers
- Use the "Change protocol" option to downgrade or upgrade individual requests
- HTTP/2 CONNECT method for SSRF testing through HTTP/2 tunnels

**Additional protocol features:**
- WebSocket messages can be replayed from Repeater
- gRPC testing via Repeater with appropriate Content-Type and binary payloads
- Test protocol downgrade attacks by forcing HTTP/1.1 on HTTP/2-capable servers

## Detection & Mitigation Awareness

Repeater traffic is difficult for defenders to distinguish from normal browser traffic because:

- Requests originate from a single IP at a manual pace
- Each request appears individually, not as part of an automated scan pattern
- The tester can use realistic headers and timing

However, defenders may notice:
- Unusual parameter values (SQL syntax, script tags, path traversal strings)
- Repeated requests to the same endpoint with slight variations
- Requests with missing or inconsistent headers compared to normal browser traffic
- Access to endpoints or parameters that legitimate users would not typically reach

## Cross-References

- [Proxy and Intercept](proxy-and-intercept.md) — source of requests sent to Repeater
- [Intruder](intruder.md) — for automated variants of Repeater testing
- [Decoder and Comparer](decoder-and-comparer.md) — comparing Repeater responses
- [Macros and Session Handling](macros-and-session-handling.md) — maintaining auth in Repeater
- [SQL Injection Testing](../05-injection/sql-injection.md)
- [Authentication Bypass](../03-authentication/authentication-bypass.md)

## References

- PortSwigger — Repeater Documentation: https://portswigger.net/burp/documentation/desktop/tools/repeater
- PortSwigger — Using Repeater: https://portswigger.net/burp/documentation/desktop/tools/repeater/using
- PortSwigger — HTTP/2 in Burp: https://portswigger.net/burp/documentation/desktop/http2
- PortSwigger Web Security Academy — SQL Injection Labs: https://portswigger.net/web-security/sql-injection
