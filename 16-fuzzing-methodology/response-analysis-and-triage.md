# Response Analysis and Triage

> **OWASP Mapping:** N/A — Methodology
> **OWASP Top 10:** N/A
> **CWE:** N/A
> **Detection Risk:** N/A
> **Impact Risk:** N/A

---

## Strategic Overview

Fuzzing generates volume. A typical directory brute-force against a medium wordlist produces 20,000+ responses. Parameter fuzzing across an application with 50 endpoints and 200 payloads generates 10,000 results. The challenge is not sending requests -- it is identifying which responses indicate actual vulnerabilities versus normal application behavior.

Response analysis is the skill that separates effective fuzzing from noise generation. An inexperienced tester runs a large wordlist, gets overwhelmed by results, and either misses real findings buried in false positives or wastes hours investigating dead ends. An experienced tester establishes a baseline, configures precise filters, and rapidly triages results into actionable categories.

This document covers systematic approaches to baseline establishment, filtering techniques, anomaly detection, false positive elimination, and efficient triage workflows for processing large fuzzing result sets.

---

## Technical Deep-Dive

### Baseline Establishment

Before fuzzing, capture the application's normal behavior. This baseline is your reference point for identifying anomalies.

**Baseline capture process:**

```bash
# Step 1: Send 10-20 normal requests to establish patterns
for i in $(seq 1 20); do
  curl -s -o /dev/null -w "Status:%{http_code} Size:%{size_download} Time:%{time_total}\n" \
    https://target.com/existing-page
done

# Step 2: Send requests for known non-existent resources
for i in $(seq 1 20); do
  curl -s -o /dev/null -w "Status:%{http_code} Size:%{size_download} Time:%{time_total}\n" \
    https://target.com/nonexistent-$(openssl rand -hex 8)
done

# Step 3: Record baseline characteristics
# Example output:
# Valid page:     Status:200 Size:15234 Time:0.089
# Not found:     Status:404 Size:4242  Time:0.023
# Not found:     Status:200 Size:4242  Time:0.021  (custom 404 returning 200)
```

**Key baseline metrics to record:**
- Response status code for valid and invalid resources
- Response body size for "not found" responses (the "boring" size)
- Response time for normal processing
- Standard response headers (Server, X-Powered-By, Content-Type)
- Whether 404s are custom (same status code as valid pages but different content)
- Redirect behavior (does the app redirect unknown paths?)

**Custom 404 detection (critical):**

Many applications return HTTP 200 for non-existent resources with a custom "not found" page. If you filter only by status code, you will miss this and get thousands of false positives:

```bash
# Compare two non-existent resources -- if same size, it is a custom 404
curl -s https://target.com/aaaaaaaaa | wc -c    # 4242 bytes
curl -s https://target.com/zzzzzzzzz | wc -c    # 4242 bytes
# Both return 4242 bytes -> this is the custom 404 size -> filter with -fs 4242
```

### Status Code Analysis

Each HTTP status code carries specific meaning during fuzzing:

#### 200 OK

```
Meaning: Request succeeded
Fuzzing context: Potential discovery hit
Action: Compare response body to baseline
  - Same size as baseline 404? -> False positive (custom 404)
  - Different size? -> Genuine discovery, investigate content
  - Contains error details? -> Information disclosure
```

#### 301/302 Redirect

```
Meaning: Resource moved/found elsewhere
Fuzzing context: Resource exists but redirects
Action: Check redirect destination
  - Redirects to login? -> Protected resource (note for auth testing)
  - Redirects to same location as baseline? -> Generic handler, likely false positive
  - Redirects to unique location? -> Genuine discovery
  - Redirect to different domain? -> Possible open redirect if input-controlled
```

#### 400 Bad Request

```
Meaning: Malformed request
Fuzzing context: Input validation triggered
Action: Examine error message
  - Generic "Bad Request"? -> Standard validation
  - Detailed error with field names? -> Information disclosure
  - Stack trace? -> Debug mode enabled, high value
```

#### 401 Unauthorized

```
Meaning: Authentication required
Fuzzing context: Protected resource discovered
Action: Note for authenticated testing phase
  - WWW-Authenticate header reveals auth mechanism
  - Different 401 response than baseline? -> Different application/service
```

#### 403 Forbidden

```
Meaning: Access denied
Fuzzing context: Resource exists but is access-controlled
Action: Note for authorization bypass testing
  - Try different HTTP methods (GET vs POST vs PUT)
  - Try path traversal variants (/admin -> /Admin, /ADMIN, /admin/, /admin/.)
  - Try header-based bypasses (X-Forwarded-For, X-Original-URL)
  - If during parameter fuzzing: specific value triggered ACL
```

#### 404 Not Found

```
Meaning: Resource does not exist
Fuzzing context: Standard negative result (usually)
Action: Compare to baseline 404
  - Same size? -> Genuine 404, skip
  - Different size? -> Custom error page for specific paths, investigate
  - Different response headers? -> Different backend handler
```

#### 405 Method Not Allowed

```
Meaning: HTTP method not supported for this endpoint
Fuzzing context: Endpoint EXISTS but wrong method used
Action: High value finding
  - The path is valid -- try other methods
  - Check Allow header for permitted methods
  - Try OPTIONS to enumerate methods
```

#### 429 Too Many Requests

```
Meaning: Rate limited
Fuzzing context: You are detected
Action: Slow down immediately
  - Note the rate limit threshold for future reference
  - Switch to slower scan rate
  - Results after 429 may be unreliable (cached blocks)
  - Consider rotating source IP if available
```

#### 500 Internal Server Error

```
Meaning: Server-side exception
Fuzzing context: HIGH VALUE -- input caused a crash
Action: Investigate immediately
  - During injection fuzzing: likely vulnerability (SQLi, SSTI, RCE)
  - During directory fuzzing: misconfigured path handler
  - Check response body for stack trace (information disclosure)
  - Re-test with simplified payload to confirm
```

#### 502/503 Bad Gateway / Service Unavailable

```
Meaning: Backend server failure or overload
Fuzzing context: Backend crashed or connection failed
Action: Potentially high value
  - During request smuggling testing: desync may have occurred
  - During parameter fuzzing: backend service crashed
  - May indicate different backend architecture (load balancer visible)
  - Could be DoS condition (document but do not exploit further)
```

### Response Size Differential Analysis

Response size is often the most reliable indicator of interesting results:

```bash
# During ffuf, observe the output:
# [Status: 200, Size: 4242, Words: 100, Lines: 50]  # Repeated = boring baseline
# [Status: 200, Size: 15678, Words: 450, Lines: 120] # Different = interesting!
# [Status: 200, Size: 4242, Words: 100, Lines: 50]  # Same = boring
# [Status: 200, Size: 8901, Words: 200, Lines: 75]  # Different = interesting!
```

**Size analysis principles:**

| Pattern | Interpretation |
|---------|---------------|
| All responses same size | No discoveries (or custom 404 for everything) |
| One response different size | Strong candidate -- investigate |
| Cluster of same-size + few outliers | Outliers are likely real findings |
| All responses different size | Dynamic content (tokens, timestamps); use word/line count instead |
| Gradually increasing size | Pagination or cumulative content; may not be interesting |

**Handling dynamic content that varies response size:**

```bash
# If response body contains random tokens, CSRF nonces, or timestamps,
# size will vary slightly for every response even with same content.
# Solution: use word count (-fw) or line count (-fl) instead of size (-fs)

# Determine baseline word count
curl -s https://target.com/nonexistent | wc -w    # 100 words
# Use word count filter
ffuf -u https://target.com/FUZZ -w wordlist.txt -fw 100
```

### Response Time Analysis

Timing anomalies reveal blind injection vulnerabilities and processing differences:

```
Pattern                    | Possible Meaning
---------------------------|-------------------------------------------
Consistent ~50ms           | Normal processing, no injection effect
One response at 5000ms     | Blind time-based injection (SLEEP/WAITFOR)
Gradually increasing time  | Resource exhaustion or growing result set
Very fast (<5ms)           | Cached response, blocked by WAF, or error
Periodic slow responses    | Server load, not injection-related
Consistent slow (~2000ms)  | Heavy processing endpoint (file ops, DB)
```

**Setting timing thresholds:**

```bash
# Establish baseline timing
for i in $(seq 1 10); do
  curl -s -o /dev/null -w "%{time_total}\n" https://target.com/api/search?q=test
done
# Average: 0.085s, Max: 0.120s

# Flag responses > 3x baseline as potential blind injection
# Threshold: 0.120 * 3 = 0.360s

# ffuf with time filter (filter responses faster than threshold)
# -ft filters responses WITH matching time, so to SHOW slow responses:
ffuf -u https://target.com/api/search?q=FUZZ -w sqli.txt -ft "<360"
# This shows only responses taking 360ms+ (potential blind injection)
```

### Content-Based Analysis

Grep response bodies for keywords that indicate vulnerabilities or information disclosure:

```bash
# Error indicators
grep -i "error\|exception\|stack trace\|fatal\|warning" responses/

# Database-related errors
grep -i "sql\|syntax\|mysql\|postgresql\|oracle\|sqlite\|odbc\|jdbc" responses/

# Path/file disclosure
grep -i "root:\|/etc/\|/var/\|C:\\\\\|\\\\Windows\\\\" responses/

# Framework/technology disclosure
grep -i "django\|laravel\|spring\|express\|flask\|rails\|struts" responses/

# Authentication/authorization indicators
grep -i "password\|credential\|token\|secret\|api.key\|auth" responses/

# Debug information
grep -i "debug\|trace\|verbose\|dump\|print_r\|var_dump\|console.log" responses/
```

### Response Header Analysis

Headers that change between responses can reveal backend routing or security mechanism differences:

```bash
# Compare headers across responses
# Interesting header changes:
# - Server: different version or software -> different backend
# - Set-Cookie: new cookie -> session/state change
# - X-Powered-By: technology disclosure
# - Content-Security-Policy: CSP change -> different application
# - X-Frame-Options: different framing policy
# - WWW-Authenticate: auth mechanism disclosure
# - X-Request-Id: backend request tracing
# - X-Cache: HIT/MISS -> caching behavior differences

# Extract specific headers from ffuf JSON output
cat ffuf_results.json | python3 -c "
import json, sys
data = json.load(sys.stdin)
for result in data.get('results', []):
    print(f\"{result['input']['FUZZ']:40s} -> {result.get('redirectlocation', 'N/A')}\")
"
```

### ffuf Filtering Mastery

ffuf provides the most comprehensive filtering options for response analysis:

#### Status Code Filtering

```bash
# Filter OUT (exclude) specific status codes
ffuf -u https://target.com/FUZZ -w wordlist.txt -fc 404
ffuf -u https://target.com/FUZZ -w wordlist.txt -fc 404,403,301

# Match ONLY specific status codes (show only these)
ffuf -u https://target.com/FUZZ -w wordlist.txt -mc 200,301,302,500
```

#### Size Filtering

```bash
# Filter by exact response size (exclude the "boring" size)
ffuf -u https://target.com/FUZZ -w wordlist.txt -fs 4242

# Filter multiple sizes
ffuf -u https://target.com/FUZZ -w wordlist.txt -fs 0,4242,4243

# Match by size (show only responses of this size)
ffuf -u https://target.com/FUZZ -w wordlist.txt -ms 15000-20000
```

#### Word and Line Count Filtering

```bash
# Filter by word count (useful when size varies due to dynamic tokens)
ffuf -u https://target.com/FUZZ -w wordlist.txt -fw 100

# Filter by line count
ffuf -u https://target.com/FUZZ -w wordlist.txt -fl 50

# Combine: exclude 404 status AND specific word count
ffuf -u https://target.com/FUZZ -w wordlist.txt -fc 404 -fw 100
```

#### Time-Based Filtering

```bash
# Filter by response time (milliseconds)
# Show only responses slower than 500ms (potential blind injection)
ffuf -u https://target.com/FUZZ -w sqli_time.txt -ft "<500"

# Note: -ft filters responses matching the time condition
# The syntax is -ft "OP VALUE" where OP is < or >
```

#### Regex Filtering

```bash
# Filter by regex match in response body
ffuf -u https://target.com/FUZZ -w wordlist.txt -fr "Not Found"
ffuf -u https://target.com/FUZZ -w wordlist.txt -fr "Page not found|404|does not exist"

# Match by regex (show only matching)
ffuf -u https://target.com/FUZZ -w wordlist.txt -mr "admin|login|dashboard"
```

#### Auto-Calibration

```bash
# Let ffuf automatically determine the baseline and filter it
ffuf -u https://target.com/FUZZ -w wordlist.txt -ac

# Auto-calibration with custom calibration strings (sends these first)
ffuf -u https://target.com/FUZZ -w wordlist.txt -ac \
  -acc "randomstring12345" -acc "anotherrandstring"

# Auto-calibration is highly recommended as a starting point
# Then refine with manual filters if needed
```

#### Combining Filters

```bash
# Complex filter combinations for precision
ffuf -u https://target.com/FUZZ -w wordlist.txt \
  -fc 404,403 \            # Exclude 404 and 403 status codes
  -fs 0 \                  # Exclude empty responses
  -fw 12 \                 # Exclude responses with exactly 12 words
  -ac                      # Also apply auto-calibration

# Real-world example: directory brute-force with good filtering
ffuf -u https://target.com/FUZZ -w /usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt \
  -ac \
  -fc 404 \
  -fs 0 \
  -t 50 \
  -rate 100 \
  -o results.json \
  -of json

# Parameter value fuzzing with multiple filters
ffuf -u "https://target.com/api/search?q=FUZZ" \
  -w /usr/share/seclists/Fuzzing/special-chars.txt \
  -fc 400 \
  -fs 234 \
  -mr "error|exception|sql|syntax" \
  -o param_fuzz.json \
  -of json
```

### Burp Intruder Response Analysis

**Grep-Match configuration:**

1. Intruder > Options > Grep - Match
2. Add patterns to flag in responses:
   - `error`, `exception`, `stack trace`
   - `SQL syntax`, `mysql`, `ORA-`
   - `root:`, `/etc/passwd`
   - `admin`, `password`, `token`
3. Intruder results show a checkbox column for each grep match
4. Sort by these columns to find flagged responses

**Grep-Extract for pulling specific values:**

1. Intruder > Options > Grep - Extract
2. Define extraction rules (e.g., extract text between `<title>` and `</title>`)
3. Results show the extracted value as a column
4. Useful for comparing page titles across responses

**Response rendering:**

- Right-click any result > "Show response in browser" to see rendered HTML
- Use Comparer (Ctrl-click two results > "Compare responses") for side-by-side diff

### False Positive Identification

False positives waste significant time. Recognize these common patterns:

**Pattern 1: Generic error handler**

```
Symptom: Multiple different inputs all return the same error page
Reality: Application returns a generic error for any invalid input
Action: Filter by response size/content, these are all the same response
```

**Pattern 2: Dynamic content causing size variation**

```
Symptom: Every response has a slightly different size (e.g., 4240-4250)
Reality: CSRF tokens, session IDs, timestamps, or random nonces in body
Action: Use word count (-fw) or line count (-fl) instead of size
  Or use -fr with regex matching the actual 404 text
```

**Pattern 3: Rate limiting masking real results**

```
Symptom: After initial results, everything returns 429 or identical response
Reality: WAF/rate limiter kicked in, subsequent responses are blocks not real
Action: Stop scan, wait, reduce rate, re-test interesting findings manually
  Results after rate limiting begins are unreliable
```

**Pattern 4: Load balancer inconsistency**

```
Symptom: Same input returns different responses on repeated tests
Reality: Multiple backend servers with slightly different configurations
Action: Send each finding 3-5 times to confirm consistency
  Note which responses vary -- these may indicate config drift (itself a finding)
```

**Pattern 5: WAF blocking with generic response**

```
Symptom: All attack payloads return 403 with same body
Reality: WAF is blocking the payload, not the application
Action: The 403 is from the WAF, not the app
  Test with non-malicious variants of the same parameter
  Try WAF bypass techniques if confirmed
```

### Triage Workflow

Process fuzzing results systematically:

```
Step 1: Raw Results Collection
  - Save full output (ffuf -o results.json -of json)
  - Record scan parameters and timing
  - Note total requests sent and completion status

Step 2: Noise Filtering
  - Remove baseline responses (custom 404s, default pages)
  - Remove rate-limit responses (429s, WAF blocks)
  - Remove known static asset responses (.css, .js, .ico)
  - Remove duplicate responses (same size + status + content hash)

Step 3: Categorization
  Organize remaining results into buckets:

  [ERROR] Status 500, stack traces, error messages
    -> Priority: HIGH (potential injection, misconfig)

  [REDIRECT] Status 301/302 to interesting locations
    -> Priority: MEDIUM (hidden endpoints, auth-protected areas)

  [AUTH] Status 401/403
    -> Priority: MEDIUM (protected resources to test with auth)

  [CONTENT] Status 200 with unique body
    -> Priority: MEDIUM-HIGH (new pages, admin panels, API endpoints)

  [TIMING] Anomalous response times
    -> Priority: HIGH (blind injection candidates)

  [HEADER] Unusual response headers
    -> Priority: LOW-MEDIUM (information disclosure)

Step 4: Manual Validation
  - For each HIGH priority finding, send request manually in Burp Repeater
  - Verify the response is reproducible (not a one-time fluke)
  - Confirm the finding is exploitable or information-disclosing
  - Document with screenshots/full request-response pairs

Step 5: Exploitation or Reporting
  - Exploitable findings: proceed to exploitation phase
  - Information disclosure: document and assess impact
  - Protected resources: note for authenticated testing
  - Edge cases: document for developer review
```

### Building Response Fingerprints

For large-scale fuzzing, fingerprint responses to automatically cluster similar results:

```python
#!/usr/bin/env python3
"""Cluster fuzzing results by response similarity."""

import hashlib
import json
import sys
from collections import defaultdict


def fingerprint_response(result):
    """Create a fingerprint from response characteristics."""
    status = result.get('status', 0)
    length = result.get('length', 0)
    words = result.get('words', 0)
    lines = result.get('lines', 0)
    redirect = result.get('redirectlocation', '')

    # Bucket length into ranges for fuzzy matching
    length_bucket = (length // 100) * 100  # Round to nearest 100

    return f"{status}:{length_bucket}:{words}:{lines}:{bool(redirect)}"


def process_ffuf_results(filepath):
    """Process ffuf JSON output and cluster by fingerprint."""
    with open(filepath) as f:
        data = json.load(f)

    results = data.get('results', [])
    clusters = defaultdict(list)

    for result in results:
        fp = fingerprint_response(result)
        clusters[fp].append(result)

    # Sort clusters by size (smallest first = most anomalous)
    sorted_clusters = sorted(clusters.items(), key=lambda x: len(x[1]))

    print(f"Total results: {len(results)}")
    print(f"Unique clusters: {len(clusters)}")
    print(f"{'=' * 70}")

    for fp, members in sorted_clusters:
        status, length_bucket, words, lines, has_redirect = fp.split(':')
        print(f"\nCluster: status={status} size~={length_bucket} "
              f"words={words} lines={lines} redirect={has_redirect}")
        print(f"  Count: {len(members)}")

        # Show samples (max 5 for large clusters, all for small)
        show_count = min(5, len(members))
        for m in members[:show_count]:
            fuzz_input = m.get('input', {}).get('FUZZ', 'N/A')
            actual_size = m.get('length', 0)
            print(f"    {fuzz_input:50s} (size={actual_size})")
        if len(members) > show_count:
            print(f"    ... and {len(members) - show_count} more")

    # Highlight anomalies (clusters with 1-3 members)
    anomalies = [(fp, m) for fp, m in sorted_clusters if len(m) <= 3]
    if anomalies:
        print(f"\n{'=' * 70}")
        print(f"ANOMALIES (clusters with <= 3 members) - INVESTIGATE THESE:")
        for fp, members in anomalies:
            for m in members:
                fuzz_input = m.get('input', {}).get('FUZZ', 'N/A')
                print(f"  [{m.get('status')}] {fuzz_input:40s} "
                      f"size={m.get('length')} words={m.get('words')}")


if __name__ == '__main__':
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <ffuf_results.json>")
        sys.exit(1)
    process_ffuf_results(sys.argv[1])
```

**Usage:**

```bash
# Run ffuf with JSON output
ffuf -u https://target.com/FUZZ -w wordlist.txt -ac -o results.json -of json

# Cluster and analyze
python3 cluster_results.py results.json
```

### Processing Large Result Sets

When dealing with 10,000+ responses:

```bash
# Step 1: Quick overview with jq
cat results.json | python3 -c "
import json, sys
from collections import Counter
data = json.load(sys.stdin)
results = data.get('results', [])
print(f'Total results: {len(results)}')
statuses = Counter(r['status'] for r in results)
for status, count in sorted(statuses.items()):
    print(f'  HTTP {status}: {count}')
sizes = Counter(r['length'] for r in results)
top_sizes = sizes.most_common(5)
print(f'Top 5 response sizes:')
for size, count in top_sizes:
    print(f'  {size} bytes: {count} responses')
"

# Step 2: Extract only anomalous results
cat results.json | python3 -c "
import json, sys
from collections import Counter
data = json.load(sys.stdin)
results = data.get('results', [])
# Find the most common size (baseline)
sizes = Counter(r['length'] for r in results)
baseline_size = sizes.most_common(1)[0][0]
# Show results that differ from baseline
anomalies = [r for r in results if r['length'] != baseline_size]
print(f'Baseline size: {baseline_size} ({sizes[baseline_size]} responses)')
print(f'Anomalies: {len(anomalies)}')
for r in anomalies:
    fuzz = r.get('input', {}).get('FUZZ', 'N/A')
    print(f'  [{r[\"status\"]}] {fuzz:50s} size={r[\"length\"]} words={r[\"words\"]}')
"

# Step 3: Sample from each size group for manual review
# This prevents reviewing thousands of identical responses
```

**Workflow for massive scans:**

1. Run initial scan with auto-calibration (`-ac`) to reduce noise upfront
2. Export to JSON for post-processing
3. Cluster by fingerprint (status + size bucket + word count)
4. Focus on small clusters (1-5 members) as anomalies
5. Sample 2-3 entries from large clusters to verify they are truly identical
6. Manually validate all anomalies in Burp Repeater

---

## Detection & Mitigation Awareness

Response analysis itself generates no additional traffic beyond the original fuzzing. The detection considerations are those of the underlying fuzzing technique.

However, manual validation of findings does generate targeted traffic:

- Repeated requests to the same endpoint with slight variations
- Requests to sensitive endpoints discovered during fuzzing (admin panels, debug pages)
- Deliberate error-triggering requests during validation

**Recommendation:** Validate findings during normal business hours and space requests to avoid triggering alerts on the newly discovered endpoints.

---

## Cross-References

- [Fuzzing Fundamentals](fuzzing-fundamentals.md) -- Core fuzzing concepts and tool usage that feeds into response analysis
- [ML Anomaly Detection](ml-anomaly-detection.md) -- Machine learning approaches to automated response classification

---

## References

- ffuf Documentation: https://github.com/ffuf/ffuf/wiki
- ffuf Filtering Guide: https://codingo.io/tools/ffuf/bounty/2020/09/17/everything-you-need-to-know-about-ffuf.html
- Burp Intruder: https://portswigger.net/burp/documentation/desktop/tools/intruder
- HTTP Status Codes: https://developer.mozilla.org/en-US/docs/Web/HTTP/Status
- Response Analysis Methodology: https://owasp.org/www-project-web-security-testing-guide/
