# Parameter and Input Fuzzing

> **OWASP Mapping:** WSTG-INPV-17 — Testing for HTTP Incoming Requests
> **OWASP Top 10:** A03:2021 Injection, A04:2021 Insecure Design
> **CWE:** CWE-20 (Improper Input Validation)
> **Detection Risk:** Medium
> **Impact Risk:** Low

---

## Strategic Overview

Every web application processes input through parameters it expects -- and often through parameters it does not advertise. Hidden parameters, debug flags, legacy fields, and undocumented API arguments represent a shadow attack surface that standard testing misses. Parameter and input fuzzing systematically discovers these hidden inputs and tests all parameter values for unexpected behaviors.

The methodology operates on two levels: first, discovering which parameters an endpoint accepts (parameter mining), and second, testing what values those parameters tolerate (value fuzzing). Together, these reveal injection points, access control bypasses, debug interfaces, and business logic flaws that are invisible to surface-level testing.

## Technical Deep-Dive

### Hidden Parameter Discovery

Applications frequently accept parameters that are not referenced in client-side code. These arise from:
- Backend frameworks that auto-bind request parameters to object properties (mass assignment)
- Debug or admin parameters left in production (`debug=true`, `admin=1`, `test=1`)
- Legacy parameters from previous application versions
- Parameters consumed by intermediary infrastructure (load balancers, CDNs, WAFs)

**Discovery Methodology:**

1. Analyze client-side source (JavaScript, HTML forms) for referenced parameter names
2. Review API documentation or OpenAPI specs for undocumented fields
3. Use automated parameter mining tools against each endpoint
4. Test common parameter names from curated wordlists
5. Analyze error messages that reference expected parameter names

### Param Miner Deep-Dive

Param Miner is a Burp Suite extension that identifies hidden parameters by observing differential responses.

**Installation:**
Burp Suite > Extender > BApp Store > Param Miner > Install

**Configuration:**

```
Param Miner > Options:
  - Max params per request: 5 (higher = faster but more noise)
  - Thread count: 4 (increase for robust targets)
  - Response diffing: Enable "check body" and "check headers"
  - Skip boring headers: Enable (filters noise)
  - Add dynamic cachebuster: Enable (prevents cached responses)
```

**Parameter Mining Strategies:**

Right-click a request > Extensions > Param Miner:

1. **Guess query parameters** -- tests GET parameter names against response
2. **Guess body parameters** -- tests POST body parameter names
3. **Guess headers** -- tests HTTP header names for response influence
4. **Guess cookies** -- tests cookie names

**Interpreting Results:**

Param Miner reports findings in Burp's Issues panel:
- **Hidden parameter found**: parameter name caused response difference
- Review the "reason" field: was it a status code change, body change, or header change?
- False positives are common; manually verify each finding by adding the parameter and comparing

```
# Param Miner found: debug=1 causes 200→200 with body change
# Verify manually:
GET /api/users HTTP/1.1
Host: target.com

# vs.

GET /api/users?debug=1 HTTP/1.1
Host: target.com
# Check if response includes debug information, stack traces, internal data
```

### Arjun for Parameter Discovery

Arjun is a CLI tool that discovers hidden HTTP parameters by analyzing response differences.

```bash
# Basic parameter discovery
arjun -u https://target.com/endpoint

# Specify HTTP method
arjun -u https://target.com/api/users -m POST

# Use custom wordlist
arjun -u https://target.com/endpoint -w custom_params.txt

# JSON parameter discovery
arjun -u https://target.com/api/endpoint -m POST -c "application/json"

# Scan multiple URLs from file
arjun -i urls.txt -oJ results.json

# Increase thread count for faster scanning
arjun -u https://target.com/endpoint -t 10

# Include headers (e.g., authentication)
arjun -u https://target.com/api/data --headers "Authorization: Bearer TOKEN"
```

**Arjun Workflow:**
1. Arjun sends a baseline request and records the response
2. It sends requests with batches of candidate parameters
3. Parameters that cause response differences are flagged
4. Results are validated individually to confirm true positives

### Input Vector Fuzzing

Each input vector has unique fuzzing considerations:

**GET Parameters**

```bash
# Single parameter value fuzzing
ffuf -u "https://target.com/search?q=FUZZ" -w payloads.txt -mc all -fc 404

# Multiple parameter fuzzing (Cluster Bomb equivalent)
ffuf -u "https://target.com/page?id=FUZZ1&action=FUZZ2" \
  -w ids.txt:FUZZ1 -w actions.txt:FUZZ2 -mode clusterbomb
```

**POST Body Parameters**

```bash
# URL-encoded POST body
ffuf -u "https://target.com/login" -X POST \
  -d "username=FUZZ&password=test" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -w usernames.txt

# Form data with multiple fuzz points
ffuf -u "https://target.com/register" -X POST \
  -d "name=test&email=FUZZ&role=user" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -w emails.txt
```

**JSON Fields**

```bash
# Fuzz a JSON field value
ffuf -u "https://target.com/api/users" -X POST \
  -H "Content-Type: application/json" \
  -d '{"username":"FUZZ","password":"test"}' \
  -w usernames.txt

# Fuzz JSON field names (discover hidden fields)
ffuf -u "https://target.com/api/users" -X POST \
  -H "Content-Type: application/json" \
  -d '{"username":"test","FUZZ":"true"}' \
  -w params.txt -fs 0
```

**XML Elements**

```bash
# Fuzz XML element content
ffuf -u "https://target.com/api/xml" -X POST \
  -H "Content-Type: application/xml" \
  -d '<?xml version="1.0"?><request><user>FUZZ</user></request>' \
  -w payloads.txt
```

**Cookie Values**

```bash
# Fuzz cookie values
ffuf -u "https://target.com/dashboard" \
  -b "session=valid_session; preference=FUZZ" \
  -w payloads.txt
```

**Multipart Form Fields**

Use Burp Intruder for multipart fuzzing, as CLI tools handle multipart boundaries less reliably. Mark the target field in Intruder and use appropriate payload lists.

### Type Confusion Fuzzing

Applications that expect one data type may behave unexpectedly when receiving another. Systematically test type transitions:

```
Expected: string "admin"
Test:
  - Integer: 1, 0, -1, 999999
  - Array: ["admin"], ["admin","admin"]
  - Object: {"key":"admin"}
  - Boolean: true, false
  - Null: null
  - Float: 1.0, 0.0, NaN, Infinity
  - Empty string: ""
```

**JSON type confusion examples:**

```json
// Original
{"user_id": "123"}

// Type confusion variants
{"user_id": 123}
{"user_id": [123]}
{"user_id": {"id": 123}}
{"user_id": true}
{"user_id": null}
{"user_id": 0}
{"user_id": ""}
```

**PHP-specific type juggling:**

```
# PHP loose comparison: "0" == false == null == ""
param=0
param=false
param=null
param[]=        # Convert to array
param=0e12345   # Scientific notation (compares as 0 in PHP)
```

### Boundary Value Fuzzing

Test values at the edges of expected ranges:

| Boundary | Test Values |
|----------|------------|
| Maximum length | Max, max+1, max*2, max*10 |
| Minimum length | 0, 1, empty string |
| Numeric range | 0, -1, MAX_INT, MIN_INT, MAX_INT+1 |
| Zero | 0, 0.0, -0, 0x00 |
| Empty | "", null, undefined, [] |
| Unicode | \u0000, \uFFFF, multi-byte sequences |

```bash
# Generate boundary values for numeric parameter
# Test id=0, id=-1, id=2147483647, id=2147483648, id=-2147483648
for val in 0 -1 2147483647 2147483648 -2147483648 9999999999; do
  curl -s -o /dev/null -w "%{http_code} %{size_download}" \
    "https://target.com/api/user?id=$val"
  echo " id=$val"
done
```

### Special Character Fuzzing

Key characters that trigger different vulnerability classes:

```
# SQL Injection indicators
' " ; -- /* */ || && = < >

# XSS indicators
< > " ' / \ ` ( ) { }

# Command injection indicators
; | & ` $() %0a %0d

# Path traversal indicators
../ ..\\ %2e%2e%2f ..%00/ ..%252f

# Null byte
%00 \x00 \u0000

# Unicode
%C0%AE (overlong dot), %EF%BC%8F (fullwidth slash)

# Control characters
%01-%1F (ASCII control range)

# Format string
%s %d %x %n %p
```

### Encoding Variation Fuzzing

The same payload in different encodings may bypass validation:

```
Original: <script>alert(1)</script>

URL encoding: %3Cscript%3Ealert(1)%3C%2Fscript%3E
Double URL encoding: %253Cscript%253Ealert(1)%253C%252Fscript%253E
HTML entity encoding: &lt;script&gt;alert(1)&lt;/script&gt;
Unicode encoding: \u003cscript\u003ealert(1)\u003c/script\u003e
Base64: PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==
Hex encoding: 0x3c7363726970743e616c6572742831293c2f7363726970743e
```

### Burp Suite Intruder Techniques

**Sniper Mode**: Single parameter fuzzing. One payload position, one wordlist. Use for testing individual parameters.

**Battering Ram**: Same payload in all positions simultaneously. Use when the same value should appear in multiple places (e.g., username in both a field and a header).

**Pitchfork**: Parallel iteration through multiple wordlists. Position 1 gets wordlist 1 line N, position 2 gets wordlist 2 line N. Use for credential pairs.

**Cluster Bomb**: All combinations of multiple wordlists. Use for testing parameter combinations but be aware of exponential growth.

**Payload Processing Rules:**

```
# In Burp Intruder > Payloads > Payload Processing:
1. Add prefix/suffix: wrap payloads with context (e.g., "admin' AND FUZZ-- -")
2. Encode: URL-encode, Base64, HTML-encode payloads
3. Hash: MD5/SHA1/SHA256 for testing hash-based parameters
4. Match/replace: transform payloads before sending
5. Invoke Burp extension: custom processing via extension
```

### Practical Parameter Fuzzing Checklist

```
[ ] 1. Map all visible parameters from client-side source
[ ] 2. Run Param Miner against each unique endpoint
[ ] 3. Run Arjun against endpoints requiring CLI testing
[ ] 4. For each discovered parameter:
    [ ] a. Test type confusion (string/int/array/null)
    [ ] b. Test boundary values (empty, max, negative)
    [ ] c. Test special characters (injection indicators)
    [ ] d. Test encoding variations
[ ] 5. For authentication-related parameters:
    [ ] a. Test admin/role escalation values
    [ ] b. Test parameter pollution (duplicate params)
[ ] 6. For numeric IDs:
    [ ] a. Test IDOR (sequential IDs, other users' IDs)
    [ ] b. Test negative values and zero
[ ] 7. Review all anomalous responses for exploitability
[ ] 8. Document findings with request/response evidence
```

### ffuf Parameter Fuzzing Workflows

```bash
# Discover hidden GET parameters
ffuf -u "https://target.com/endpoint?FUZZ=true" \
  -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt \
  -fs 4242  # filter standard response size

# POST parameter discovery with authentication
ffuf -u "https://target.com/api/settings" -X POST \
  -H "Cookie: session=abc123" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "FUZZ=true" \
  -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt \
  -fs 1234

# Recursive parameter value fuzzing with output
ffuf -u "https://target.com/search?category=FUZZ" \
  -w categories.txt \
  -o results.json -of json \
  -mc 200 -ml 50  # match 200 status with >50 lines
```

## Detection & Mitigation Awareness

**Detection Indicators:**
- Rapid sequential requests with varying parameter names to the same endpoint
- Unusual parameter names in access logs that do not match application code
- Elevated 400-series error rates indicating malformed input
- WAF logs showing parameter tampering patterns

**Evasion Considerations:**
- Use Param Miner's cachebuster to avoid cached responses masking results
- Space requests over time to avoid rate-limit triggers
- Rotate through different parameter batching sizes
- Test during high-traffic periods to blend with legitimate requests

## Cross-References

- [Parameter Analysis](../03-mapping-and-analysis/parameter-analysis.md) -- initial parameter mapping during reconnaissance
- [SQL Injection](../06-injection-attacks/sql-injection.md) -- exploiting injection points discovered through fuzzing
- [Fuzzing Fundamentals](fuzzing-fundamentals.md) -- overall fuzzing methodology and tool comparison
- [API Fuzzing](api-fuzzing.md) -- parameter fuzzing in API contexts

## References

- OWASP Testing Guide: WSTG-INPV-17 (https://owasp.org/www-project-web-security-testing-guide/)
- Param Miner (https://github.com/PortSwigger/param-miner)
- Arjun (https://github.com/s0md3v/Arjun)
- ffuf (https://github.com/ffuf/ffuf)
- SecLists Parameter Names (https://github.com/danielmiessler/SecLists)
- James Kettle, "Web Cache Entanglement" (PortSwigger Research)
