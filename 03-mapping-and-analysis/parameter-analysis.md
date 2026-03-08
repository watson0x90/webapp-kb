# Parameter Analysis

> **OWASP Mapping:** WSTG-INFO-09 — Fingerprint Web Application Framework
> **OWASP Top 10:** A03:2021 Injection, A01:2021 Broken Access Control
> **CWE:** CWE-235 (Improper Handling of Extra Parameters)
> **Detection Risk:** Medium
> **Impact Risk:** Low

---

## Strategic Overview

Parameter analysis goes beyond simple entry point enumeration to systematically discover hidden parameters, test parameter handling behavior, and identify parameters that may be vulnerable to injection, mass assignment, or access control bypass. Applications frequently accept parameters that are not documented or visible in the user interface, either due to legacy code, debugging functionality, or framework behavior. Discovering these hidden parameters often reveals the most impactful vulnerabilities in an assessment.

The detection risk is rated Medium because parameter discovery tools generate numerous requests with unusual parameter names and values, which WAFs and behavioral analysis systems can detect. However, the traffic often blends with normal application usage when performed carefully.

## Technical Deep-Dive

### Identifying All Input Parameters

Systematically catalog every parameter the application processes, across all input channels.

**GET Query String Parameters:**
```http
GET /search?q=test&category=electronics&page=1&sort=price&order=asc&lang=en HTTP/1.1
```

**POST Form-Encoded Parameters:**
```http
POST /profile/update HTTP/1.1
Content-Type: application/x-www-form-urlencoded

first_name=John&last_name=Doe&email=john@example.com&newsletter=true
```

**JSON Body Parameters:**
```http
POST /api/users HTTP/1.1
Content-Type: application/json

{
  "username": "testuser",
  "email": "test@example.com",
  "password": "Password123!",
  "profile": {
    "bio": "Test bio",
    "avatar_url": "https://example.com/img.jpg"
  }
}
```

**XML Body Parameters:**
```http
POST /api/order HTTP/1.1
Content-Type: application/xml

<?xml version="1.0"?>
<order>
  <item id="1234">
    <quantity>2</quantity>
    <price>29.99</price>
  </item>
  <shipping>express</shipping>
</order>
```

**Cookie Parameters:**
```http
Cookie: session=abc123def456; user_role=standard; debug=false; feature_new_ui=1
```

**Custom Header Parameters:**
```http
X-Forwarded-For: 10.0.0.1
X-Original-URL: /admin/dashboard
X-Custom-Auth: token123
X-Request-ID: uuid-value
```

**Multipart Form Data:**
```http
POST /upload HTTP/1.1
Content-Type: multipart/form-data; boundary=----Boundary

------Boundary
Content-Disposition: form-data; name="file"; filename="report.pdf"
Content-Type: application/pdf

[file content]
------Boundary
Content-Disposition: form-data; name="description"

Quarterly report
------Boundary--
```

### Hidden Parameter Discovery Methodology

Hidden parameters exist because of:
- Debugging flags left in production (debug, test, verbose)
- Admin overrides not exposed in the UI (role, isAdmin, is_staff)
- Legacy parameters from previous versions still processed
- Framework-level parameters (e.g., Rails _method, ASP.NET __VIEWSTATE)
- Feature flags (enable_feature_x, beta)

**Manual discovery approach:**
1. Review JavaScript source code for parameter names
2. Check HTML comments for removed form fields
3. Analyze error messages that reference parameter names
4. Review API documentation (if available) for undocumented parameters
5. Test common parameter names based on application context

```bash
# Extract parameter names from JavaScript files
curl -s https://target.com/static/app.js | grep -oP '["'"'"']([a-zA-Z_][a-zA-Z0-9_]*)["'"'"']\s*:' | sort -u

# Extract from HTML forms and hidden fields
curl -s https://target.com/page | grep -oP 'name="([^"]*)"' | sort -u

# Extract from URL patterns in JavaScript
curl -s https://target.com/static/app.js | grep -oP '[?&]([a-zA-Z_][a-zA-Z0-9_]*)=' | sort -u
```

### Param Miner (Burp Extension)

Param Miner is the primary tool for automated hidden parameter discovery. It works by sending requests with candidate parameter names and analyzing differential responses.

**Installation:**
1. Burp > Extender > BApp Store
2. Search "Param Miner" and install
3. Extension adds context menu options and a dedicated output tab

**Practical Param Miner Workflow:**

**Step 1: Configure Param Miner**
1. Navigate to Extender > Extensions > Param Miner > Options
2. Key settings:
   - "Add dynamic cachebuster" - Enabled (prevents cached responses from interfering)
   - "Add header cachebuster" - Enabled
   - "Response" detection method - Use "response diffing" for most cases
   - "Max params per request" - Start with 20, adjust based on application behavior
   - "Force Bulk Scan" - Enable for faster scanning when responses are stable
3. Under "Wordlists":
   - Default wordlists cover common parameters
   - Add custom wordlists based on application-specific terms

**Step 2: Target Selection**
1. Browse the application to populate Burp site map
2. Identify key endpoints (login, search, profile, admin, API)
3. Right-click a request in Proxy History or Site Map

**Step 3: Run Discovery**
1. Right-click target request > "Extensions" > "Param Miner"
2. Choose scan type:
   - **"Guess GET parameters"** - Appends parameters to query string
   - **"Guess POST parameters"** - Adds form/JSON body parameters
   - **"Guess headers"** - Tests custom header values
   - **"Guess cookies"** - Tests cookie parameter names
3. Param Miner sends requests with candidate parameters and detects differences

**Step 4: Analyze Results**
1. Check Extender > Extensions > Param Miner > Output
2. Review "Issues" in Dashboard for Param Miner findings
3. Findings show parameter name, evidence of impact, and the request/response
4. Manually verify each finding by sending the request with the parameter to Repeater

**Example findings:**
```
Found parameter: debug=true
  Evidence: Response includes stack trace / debug information

Found parameter: role=admin
  Evidence: Response includes admin navigation elements

Found parameter: X-Original-URL: /admin
  Evidence: 200 response instead of 403 (path traversal via header)

Found header: X-Forwarded-Host: attacker.com
  Evidence: Response includes attacker.com in generated URLs (cache poisoning)
```

### Header Injection Testing

HTTP headers that influence server-side routing or processing are valuable targets.

**X-Forwarded-For and related headers:**
```http
# IP-based access control bypass
X-Forwarded-For: 127.0.0.1
X-Real-IP: 127.0.0.1
X-Client-IP: 127.0.0.1
X-Originating-IP: 127.0.0.1
True-Client-IP: 127.0.0.1
CF-Connecting-IP: 127.0.0.1
Forwarded: for=127.0.0.1
```

**URL rewrite headers:**
```http
# Path-based access control bypass
X-Original-URL: /admin/users
X-Rewrite-URL: /admin/users
X-Custom-IP-Authorization: 127.0.0.1

# Request routing manipulation
Host: internal-admin.target.com
X-Forwarded-Host: attacker.com
X-Host: attacker.com
```

**Testing methodology:**
```bash
# Test if X-Forwarded-For bypasses IP restrictions
curl -s -H "X-Forwarded-For: 127.0.0.1" https://target.com/admin

# Test URL rewrite headers against restricted paths
curl -s -H "X-Original-URL: /admin" https://target.com/anything
curl -s -H "X-Rewrite-URL: /admin" https://target.com/

# Test host header injection
curl -s -H "Host: attacker.com" https://target.com/password-reset
```

### HTTP Parameter Pollution (HPP)

HPP exploits differences in how web servers, application frameworks, and WAFs handle duplicate parameters.

**Server behavior with duplicate parameters:**
| Technology | `?a=1&a=2` Result |
|------------|-------------------|
| PHP/Apache | Last value (`a=2`) |
| ASP.NET/IIS | All values (`a=1,2`) |
| JSP/Tomcat | First value (`a=1`) |
| Python/Flask | First value (`a=1`) |
| Node.js/Express | Array (`a=['1','2']`) |
| Ruby on Rails | Last value (`a=2`) |

**Testing HPP:**
```bash
# Basic HPP - duplicate parameter with different values
curl -s "https://target.com/transfer?to=victim&amount=100&to=attacker"

# HPP to bypass WAF (WAF checks first, app uses last)
curl -s "https://target.com/search?q=safe&q=<script>alert(1)</script>"

# HPP in POST body
curl -s -X POST https://target.com/api/action \
  -d "user=regular&action=view&user=admin"

# HPP across parameter locations (GET + POST)
curl -s -X POST "https://target.com/api/action?role=user" \
  -d "role=admin"
```

### Mass Assignment Parameter Discovery

Mass assignment vulnerabilities occur when applications bind request parameters directly to internal object properties without filtering.

```bash
# Identify writable properties by adding extra fields
# Original request:
curl -s -X PUT https://target.com/api/profile \
  -H "Content-Type: application/json" \
  -d '{"name":"Test User","bio":"Hello"}'

# Mass assignment attempt - add privileged fields:
curl -s -X PUT https://target.com/api/profile \
  -H "Content-Type: application/json" \
  -d '{"name":"Test User","bio":"Hello","role":"admin","is_admin":true,"is_staff":true,"balance":99999,"verified":true,"email_verified":true}'
```

**Common mass assignment targets:**
```json
{
  "role": "admin",
  "is_admin": true,
  "is_staff": true,
  "admin": true,
  "verified": true,
  "active": true,
  "balance": 99999,
  "credits": 99999,
  "discount": 100,
  "price": 0,
  "is_superuser": true,
  "permissions": ["admin"],
  "group": "administrators",
  "email_verified": true,
  "two_factor_enabled": false,
  "password_reset_required": false
}
```

**Discovery methodology:**
1. Capture a normal update/create request
2. Note the accepted parameters
3. Check API documentation or error messages for additional field names
4. Review JavaScript source for object property names
5. Add candidate parameters one at a time
6. Compare responses and verify changes took effect

### Content-Type Manipulation

Applications may process different content types inconsistently, with varying levels of validation.

```bash
# Original JSON request
curl -s -X POST https://target.com/api/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"test"}'

# Convert to form-encoded
curl -s -X POST https://target.com/api/login \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d 'username=admin&password=test'

# Convert to XML (may enable XXE)
curl -s -X POST https://target.com/api/login \
  -H "Content-Type: application/xml" \
  -d '<?xml version="1.0"?><root><username>admin</username><password>test</password></root>'

# Test with unexpected content types
curl -s -X POST https://target.com/api/login \
  -H "Content-Type: text/plain" \
  -d '{"username":"admin","password":"test"}'
```

**Why this matters:**
- XML parsers may be vulnerable to XXE when JSON is expected
- Form-encoded handling may bypass JSON schema validation
- WAFs may only inspect expected content types
- Different parsers may handle special characters differently

### Parameter Naming Convention Analysis for IDOR

Analyze parameter naming patterns to identify predictable identifiers.

```
# Sequential integer IDs (highly vulnerable to IDOR)
/api/users/1234
/api/orders/5678
/api/invoices/91011

# UUID/GUID (harder to enumerate but not immune)
/api/users/550e8400-e29b-41d4-a716-446655440000

# Base64-encoded values (decode to check for sequential values)
/api/resource/MTIzNA==     # Base64 of "1234"

# Composite identifiers
/api/org/acme/users/john.doe

# Hash-based identifiers (may be predictable if input is known)
/api/reset/5d41402abc4b2a76b9719d911017c592   # MD5 of "hello"
```

**Testing IDOR patterns:**
```bash
# Test sequential ID enumeration
for id in $(seq 1 20); do
    status=$(curl -s -o /dev/null -w "%{http_code}" \
      -H "Authorization: Bearer YOUR_TOKEN" \
      "https://target.com/api/users/${id}")
    echo "ID ${id}: ${status}"
done

# Decode base64 parameters to check for patterns
echo "MTIzNA==" | base64 -d
# Output: 1234

# Test with your own user ID vs other IDs
# Your ID: GET /api/users/42 -> 200
# Other ID: GET /api/users/43 -> 200 (IDOR if returns other user's data)
```

### Tools for Parameter Discovery

**Arjun - HTTP Parameter Discovery:**
```bash
# Install
pip install arjun

# Discover GET parameters
arjun -u https://target.com/endpoint -m GET

# Discover POST parameters (JSON)
arjun -u https://target.com/api/endpoint -m POST --json

# Discover POST parameters (form-encoded)
arjun -u https://target.com/endpoint -m POST

# Use custom wordlist
arjun -u https://target.com/endpoint -w custom-params.txt

# Include headers (authentication)
arjun -u https://target.com/api/endpoint --headers "Authorization: Bearer TOKEN"

# Adjust rate and chunk size
arjun -u https://target.com/endpoint -t 10 -c 50
```

**x8 - Hidden Parameter Discovery:**
```bash
# Install: https://github.com/Sh1Yo/x8

# Discover parameters with automatic method detection
x8 -u https://target.com/api/endpoint -w params.txt

# Specify request details
x8 -u https://target.com/api/endpoint -X POST \
  -H "Content-Type: application/json" \
  -b '{"known_param":"value"}' \
  -w params.txt
```

### Burp Intruder for Parameter Fuzzing

**Configured parameter fuzzing workflow:**

1. Send a baseline request to Intruder
2. Clear all default payload positions
3. Add payload position at the parameter value to fuzz
4. Configure payload set:
   - For parameter name discovery: use a parameter wordlist
   - For value fuzzing: use context-appropriate payloads
5. Configure grep-match rules to detect interesting responses
6. Launch attack and sort by response length/status code differences

**Example: Fuzzing for hidden GET parameters**
```
GET /api/endpoint?FUZZ=true HTTP/1.1
Host: target.com
Authorization: Bearer TOKEN
```

Payload position on "FUZZ" with a parameter name wordlist. Sort results by response length to identify parameters that changed the response.

## Detection & Mitigation Awareness

Parameter analysis generates more detectable traffic than passive mapping because it sends numerous requests with unusual or unexpected parameters.

**Detection indicators:**
- High volume of requests with varying parameter names to the same endpoint
- Requests containing common attack parameter names (debug, admin, role)
- Parameter pollution patterns (duplicate parameters)
- Content-type switching on the same endpoint
- Sequential ID enumeration patterns
- Param Miner's distinctive request patterns (cachebuster parameters)

**Evasion considerations:**
- Spread parameter discovery across time to reduce request volume spikes
- Use realistic parameter values rather than obvious test strings
- Rotate source IPs if possible
- Param Miner's built-in cachebusters help avoid cached response contamination

**Mitigation recommendations for defenders:**
- Whitelist accepted parameters and reject unexpected ones
- Implement strong typing for all parameters
- Use allowlists for mass assignment protection (never bind all request fields)
- Normalize parameter handling across all layers (WAF, framework, application)
- Log and alert on requests containing known debug/admin parameters
- Use UUIDs or other non-sequential identifiers for resource references
- Validate Content-Type headers and reject unexpected formats

## Cross-References

- [SQL Injection](../06-injection-attacks/sql-injection.md)
- [IDOR](../05-authorization-attacks/idor.md)
- [Parameter and Input Fuzzing](../../16-fuzzing-methodology/parameter-and-input-fuzzing.md) -- Systematic parameter fuzzing techniques and automation

## References

- OWASP WSTG: Fingerprint Web Application Framework (WSTG-INFO-09)
- OWASP Mass Assignment Cheat Sheet
- OWASP HTTP Parameter Pollution
- Param Miner: https://github.com/PortSwigger/param-miner
- Arjun: https://github.com/s0md3v/Arjun
- x8: https://github.com/Sh1Yo/x8
- PortSwigger Research: Web Cache Poisoning (parameter-based)
- PortSwigger Research: HTTP Parameter Pollution
