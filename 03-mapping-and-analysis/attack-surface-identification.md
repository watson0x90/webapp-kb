# Attack Surface Identification

> **OWASP Mapping:** WSTG-INFO-07 — Map Execution Paths Through Application
> **OWASP Top 10:** N/A (Reconnaissance Phase)
> **CWE:** N/A
> **Detection Risk:** Low
> **Impact Risk:** Low

---

## Strategic Overview

Attack surface identification transforms a mapped application into a prioritized list of testable targets. Every input that reaches server-side processing is a potential attack vector, but not all vectors carry equal risk. A form field that feeds a SQL query is far more dangerous than a static page selector. The goal is to enumerate every entry point, classify it by the type of processing it triggers, and prioritize testing based on potential impact.

Real-world breaches consistently originate from overlooked attack surface: an undocumented API endpoint, a forgotten admin parameter, a third-party integration that accepts untrusted data. Thorough identification prevents these gaps.

## Technical Deep-Dive

### Entry Point Enumeration

Every mechanism through which user-controlled data enters the application constitutes an entry point. Enumerate all of the following categories systematically.

**URL Parameters (GET):**
```
https://target.com/search?q=test&page=1&sort=date&order=asc
https://target.com/user/profile?id=1234
https://target.com/api/v1/items?filter=active&limit=50
```

**POST Body Parameters:**
```http
POST /login HTTP/1.1
Content-Type: application/x-www-form-urlencoded

username=admin&password=test123&remember=true
```

**JSON Request Bodies:**
```http
POST /api/users HTTP/1.1
Content-Type: application/json

{"name":"test","email":"test@example.com","role":"user","preferences":{"theme":"dark"}}
```

**HTTP Headers (user-controllable):**
```
Cookie: session=abc123; preferences=eyJsYW5nIjoiZW4ifQ==
X-Forwarded-For: 127.0.0.1
Referer: https://target.com/dashboard
Authorization: Bearer eyJhbGciOiJIUzI1NiJ9...
X-Custom-Header: application-specific-value
Accept-Language: en-US,en;q=0.9
```

**Path Parameters:**
```
/api/users/1234/orders/5678
/files/download/report-2024.pdf
/profile/username123
```

**Cookie Values:**
```
session=abc123
user_prefs=base64encodedvalue
tracking_id=uuid-value
feature_flags=flagA|flagB
```

**File Upload Fields:**
```html
<input type="file" name="avatar" accept="image/*">
<input type="file" name="document" accept=".pdf,.doc,.xlsx">
```

### Trust Boundary Identification

Trust boundaries separate zones of different privilege levels. Every boundary crossing is a high-value test target.

**Common trust boundaries:**
1. **Public to Authenticated:** Login forms, registration, password reset
2. **User to Admin:** Admin panel access, role-based function access
3. **Client to Server:** All HTTP requests (never trust client-side validation)
4. **Application to Database:** SQL queries, ORM operations
5. **Application to OS:** File operations, command execution, process spawning
6. **Application to Third Party:** API calls to external services
7. **Frontend to Backend API:** Single-page application to REST/GraphQL API
8. **Internal to External Network:** SSRF-capable endpoints

**Mapping trust boundaries:**
```
[Browser] --HTTPS--> [WAF/CDN] --HTTP--> [Web Server] ---> [App Server]
                                                              |
                                    [Database] <--- SQL ------+
                                    [File System] <-- Path ---+
                                    [OS Commands] <-- Exec ---+
                                    [External API] <-- HTTP --+
                                    [Mail Server] <-- SMTP ---+
```

Document each boundary crossing:
- What data crosses the boundary
- What validation/sanitization occurs at the boundary
- What processing happens on the other side
- What the impact of a bypass would be

### Data Flow Tracing

For each significant input, trace the data through the application.

**Template:**
```
Input: Search query parameter (?q=)
  -> Entry: GET /search?q=VALUE
  -> Processing: Server-side search function
  -> Storage: Search logged to analytics database
  -> Output: Results rendered in HTML response
  -> Secondary: Search term displayed in "You searched for: X"

Risk assessment:
  - SQL Injection: If search queries database directly
  - XSS: If search term reflected in response without encoding
  - Log Injection: If search term logged without sanitization
  - Information Disclosure: If search errors reveal database structure
```

**High-risk data flows to prioritize:**
1. User input to database query (SQL injection)
2. User input to HTML output (XSS)
3. User input to file path (path traversal)
4. User input to OS command (command injection)
5. User input to URL/redirect (SSRF, open redirect)
6. User input to email content (header injection)
7. User input to XML parser (XXE)
8. User input to template engine (SSTI)
9. User input to serialization (deserialization attacks)
10. User input to LDAP query (LDAP injection)

### Third-Party Integration Points

Third-party integrations introduce attack surface that the application developers may not fully control or understand.

**Common integration types:**

| Integration | Attack Surface | Risk |
|-------------|---------------|------|
| Payment gateway (Stripe, PayPal) | Callback URLs, webhook validation, amount manipulation | High |
| SSO/OAuth (Google, Azure AD) | Redirect URI manipulation, state parameter, token handling | High |
| CDN (Cloudflare, Akamai) | Cache poisoning, origin exposure, bypass headers | Medium |
| Analytics (Google Analytics) | JavaScript injection via tracking parameters | Low |
| Email service (SendGrid, SES) | Template injection, header injection | Medium |
| File storage (S3, Azure Blob) | Misconfigured permissions, direct access URLs | High |
| Maps/geocoding APIs | API key exposure, SSRF through proxy endpoints | Low |

**Discovery methods:**
```bash
# Find third-party JavaScript includes
curl -s https://target.com | grep -oP 'src="https?://[^"]*"' | sort -u

# Identify third-party API calls in JavaScript bundles
curl -s https://target.com/static/app.js | grep -oP 'https?://[a-zA-Z0-9.-]+\.[a-z]{2,}' | sort -u

# Check for webhook endpoints
# Look for /webhook, /callback, /notify, /ipn paths in site map
```

### File Upload and Download Functionality

File operations are consistently high-risk attack surface.

**Upload analysis checklist:**
- What file types are accepted? (check both client-side and server-side validation)
- What is the maximum file size?
- Where are files stored? (web root, separate storage, cloud)
- Are filenames preserved or randomized?
- Is file content validated (magic bytes, not just extension)?
- Can uploaded files be accessed directly via URL?
- Is there processing (image resize, document conversion)?

**Download analysis checklist:**
- Are file paths derived from user input?
- Can path traversal access files outside intended directory?
- Are downloads authenticated and authorized?
- Is there a direct file reference or an indirect reference (ID)?

### WebSocket Endpoints

WebSocket connections maintain persistent bidirectional communication and often have weaker security controls than HTTP endpoints.

```javascript
// Discovering WebSocket connections
// Check browser DevTools > Network > WS tab
// Look for ws:// or wss:// connections

// Common WebSocket endpoint patterns:
// /ws, /socket, /websocket, /realtime, /live, /stream
// /socket.io/?EIO=4&transport=websocket
// /signalr/negotiate, /hub
```

**WebSocket attack surface:**
- Authentication: Is the WebSocket connection authenticated? How?
- Authorization: Are messages validated for the current user's permissions?
- Input validation: Are WebSocket messages validated as rigorously as HTTP?
- Origin validation: Is the Origin header checked?
- Rate limiting: Can messages be sent at unlimited rates?

**Testing with Burp:**
1. Proxy > WebSockets history shows all WebSocket messages
2. Right-click messages to send to Repeater for manipulation
3. Modify message content and observe server responses

### Hidden and Undocumented Functionality

```bash
# Check JavaScript files for API endpoints
# Download and search all JS bundles
wget -r -l1 -A.js https://target.com/
grep -rhoP '["'"'"'](/api/[^"'"'"']+)["'"'"']' *.js | sort -u

# Search for hidden form fields
curl -s https://target.com/form-page | grep -i 'type="hidden"'

# Look for commented-out functionality
curl -s https://target.com/page | grep -oP '<!--.*?-->'

# Check for debug/test parameters
# Common: debug=true, test=1, verbose=1, admin=1
```

### Client-Side Storage

Modern applications store significant data client-side, which attackers can read and modify.

```javascript
// Enumerate localStorage
for (let i = 0; i < localStorage.length; i++) {
    let key = localStorage.key(i);
    console.log(key + ": " + localStorage.getItem(key));
}

// Enumerate sessionStorage
for (let i = 0; i < sessionStorage.length; i++) {
    let key = sessionStorage.key(i);
    console.log(key + ": " + sessionStorage.getItem(key));
}

// Check IndexedDB databases
indexedDB.databases().then(dbs => console.log(dbs));

// Check cookies accessible via JavaScript
console.log(document.cookie);
```

**What to look for:**
- Authentication tokens or session identifiers
- User role or permission flags (client-side enforcement)
- Cached API responses containing sensitive data
- Feature flags or application configuration
- Encryption keys or API keys

### Prioritizing Attack Surface by Risk

Not all entry points carry equal risk. Prioritize based on what processing the input triggers.

**Critical Priority (test first):**
- Parameters that query databases (search, filters, lookups)
- File path parameters (download, include, template)
- Parameters used in redirects or URL construction
- File upload functionality
- Deserialization endpoints
- Admin/privileged functionality accessible to lower roles

**High Priority:**
- User input reflected in responses (XSS vectors)
- Authentication and session management
- Payment and financial transaction parameters
- Parameters controlling access to other users' data
- API endpoints accepting structured data (JSON, XML)

**Medium Priority:**
- Client-side storage manipulation
- Third-party integration callbacks
- WebSocket message content
- Non-critical form submissions

**Lower Priority:**
- Static content parameters (pagination, sorting)
- Analytics and tracking parameters
- UI preference parameters

### Burp Suite Workflow

**Scope Configuration:**
1. Target > Scope settings > Add target URLs
2. Include relevant subdomains and API domains
3. Exclude third-party domains, logout URLs, and known destructive endpoints

**Site Map Annotations:**
1. Browse the application to populate the site map
2. Right-click items to add comments noting their function and risk level
3. Use highlighting colors to categorize:
   - Red: Critical attack surface (auth, DB queries, file ops)
   - Orange: High-risk endpoints (data modification, privilege-dependent)
   - Yellow: Medium-risk (reflected input, third-party calls)
   - Green: Lower-risk (static, informational)

**Identifying Interesting Endpoints:**
1. Filter site map by parameter count (more parameters = more attack surface)
2. Filter by response type (JSON responses often indicate API endpoints)
3. Look for endpoints returning different status codes for different users
4. Note endpoints with large response bodies (potential data exposure)

## Detection & Mitigation Awareness

Attack surface identification primarily generates normal-looking HTTP traffic. Detection is unlikely unless automated tools are used aggressively.

**Indicators that defenders may observe:**
- Sequential access to all application pages in rapid succession
- Requests to unusual paths (debug, admin, internal endpoints)
- Excessive parameter fuzzing on a single endpoint
- WebSocket connection testing with malformed messages

**Mitigation strategies for developers:**
- Minimize attack surface: disable unused features, remove debug endpoints
- Enforce least privilege: ensure each endpoint validates authorization
- Validate all inputs at trust boundaries, server-side
- Implement proper error handling that does not leak internal details
- Use indirect references (UUIDs) instead of sequential IDs
- Remove client-side enforcement of security decisions

## Cross-References

- [Threat Modeling](../00-methodology/webapp-threat-modeling.md)

## References

- OWASP WSTG: Map Execution Paths Through Application (WSTG-INFO-07)
- OWASP Attack Surface Analysis Cheat Sheet
- OWASP Testing Guide v4.2: Identify Application Entry Points
- PortSwigger: Mapping the Application
- OWASP API Security Top 10 (2023)
