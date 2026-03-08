# Fuzzing Fundamentals

> **OWASP Mapping:** N/A — Methodology
> **OWASP Top 10:** N/A
> **CWE:** N/A
> **Detection Risk:** Low
> **Impact Risk:** Low

---

## Strategic Overview

Fuzzing is a dynamic testing technique that feeds unexpected, malformed, or semi-random data to application inputs to provoke unhandled behaviors -- crashes, errors, information leaks, and security-relevant state changes. In web application penetration testing, fuzzing bridges the gap between manual testing and automated scanning by systematically exploring input spaces that neither approach covers well alone.

Where manual testing relies on tester intuition and automated scanners follow fixed rule sets, fuzzing occupies the middle ground: it is systematic enough to cover large input spaces yet flexible enough to discover unexpected vulnerability classes. A single fuzzing campaign against hidden parameters, unusual header combinations, or boundary values can surface issues that would take hours of manual probing.

Fuzzing matters because modern web applications accept input through dozens of vectors -- URL parameters, request headers, cookies, JSON bodies, file uploads, WebSocket frames -- and developers rarely validate all of them consistently. Every unvalidated input is a potential attack surface that fuzzing can expose.

## Technical Deep-Dive

### Fuzzing Types

**Mutation-Based Fuzzing (Dumb Fuzzing)**

Mutation-based fuzzing starts with valid, known-good inputs and applies random or semi-random transformations: bit flips, byte insertions, field truncation, type substitution. It requires no knowledge of the input format.

Strengths: easy to set up, requires only sample inputs, can find unexpected edge cases.
Weaknesses: low code coverage for complex parsers, many invalid inputs rejected early.

```
# Simple mutation with radamsa
echo "username=admin&password=secret" | radamsa
# Output might be: username=admin&password=secre\x00\x00t
```

**Generation-Based Fuzzing (Smart Fuzzing)**

Generation-based fuzzing constructs inputs from a grammar, schema, or protocol specification. It produces structurally valid inputs with fuzzed field values, achieving deeper code coverage.

Strengths: higher coverage of application logic, fewer rejected inputs, can target specific fields.
Weaknesses: requires upfront specification work, may miss issues outside the defined grammar.

```
# Schemathesis generates test cases from an OpenAPI spec
schemathesis run https://target.com/openapi.json --checks all
```

**Coverage-Guided Fuzzing**

Coverage-guided fuzzers instrument the target to track which code paths each input exercises, then mutate inputs that reach new code. While more common in binary fuzzing (AFL, libFuzzer), the principle applies to web testing through response analysis: inputs that produce new response patterns warrant further mutation.

In web application contexts, coverage-guided principles manifest as:
- Tracking unique response status codes and body hashes across fuzzing iterations
- Prioritizing inputs that produce new error messages or response structures
- Using response timing as a proxy for code path depth (slower = deeper processing)
- Feeding interesting responses back into the mutation engine as new seeds

**Hybrid Fuzzing**

In practice, effective web fuzzing combines multiple approaches. A typical workflow starts with generation-based fuzzing against documented API endpoints (using the OpenAPI spec), then applies mutation-based fuzzing to the responses and edge cases discovered in the first pass. Finally, targeted wordlist-based fuzzing addresses specific vulnerability classes (SQL injection, XSS) against parameters identified as interesting.

```
# Hybrid approach example:
# 1. Schema-based generation for API coverage
schemathesis run https://target.com/openapi.json --checks all

# 2. Mutation fuzzing against interesting endpoints found in step 1
echo '{"user_id": 1, "action": "transfer"}' | radamsa -n 100 | while read line; do
  curl -s -X POST -H "Content-Type: application/json" -d "$line" \
    https://target.com/api/transaction
done

# 3. Targeted wordlist fuzzing for injection on discovered parameters
ffuf -u "https://target.com/api/transaction?user_id=FUZZ" -w sqli-payloads.txt
```

### Fuzzing Lifecycle

```
1. Target Analysis
   └─ Identify application technology, input vectors, authentication requirements

2. Input Identification
   └─ Map all parameters, headers, cookies, body fields, upload points

3. Corpus Creation
   └─ Collect valid inputs, build or select wordlists, create seed files

4. Fuzzing Execution
   └─ Configure tool, set rate limits, launch campaigns

5. Response Analysis
   └─ Filter by status code, response length, timing, error signatures

6. Triage
   └─ Classify anomalies: false positive, information leak, vulnerability

7. Exploitation
   └─ Develop proof-of-concept from confirmed findings
```

### When to Fuzz vs. Other Techniques

| Scenario | Technique | Reasoning |
|----------|-----------|-----------|
| Known vulnerability class (SQLi in login) | Manual testing with targeted payloads | Faster, higher confidence |
| Unknown parameter names | Fuzzing with parameter wordlist | Systematic discovery |
| Complex business logic | Manual + fuzzing hybrid | Logic requires understanding; fuzzing finds edge cases |
| File upload validation | Mutation fuzzing | Many format variations to test |
| Rate limiting assessment | Incremental fuzzing | Systematic threshold discovery |
| Known-good API with schema | Generation-based fuzzing | Schema drives comprehensive test cases |
| Binary protocol over WebSocket | Mutation fuzzing | Bit-level mutations find parser bugs |

### Input Vectors Suitable for Fuzzing

**URL Parameters (GET/POST)**
The most common fuzzing target. Both parameter names and values are fuzzable.

```bash
# Fuzz parameter values
ffuf -u "https://target.com/search?q=FUZZ" -w wordlist.txt

# Fuzz parameter names
ffuf -u "https://target.com/api?FUZZ=test" -w params.txt
```

**HTTP Headers**
Custom and standard headers that influence server behavior. X-Forwarded-For, Host, Accept, Content-Type, and application-specific headers.

```bash
# Fuzz header values
ffuf -u "https://target.com/" -H "X-Custom-Header: FUZZ" -w payloads.txt
```

**Cookies**
Session tokens, preference cookies, and application-specific cookie values.

**JSON/XML Body Fields**
Structured data where type confusion, nesting depth, and field injection are viable.

```bash
# Fuzz JSON field values
ffuf -u "https://target.com/api/users" -X POST \
  -H "Content-Type: application/json" \
  -d '{"username":"FUZZ","role":"user"}' -w usernames.txt
```

**File Uploads**
Filename, content type, file content, and boundary manipulation in multipart requests.

**WebSocket Messages**
Both text and binary WebSocket frames, particularly in real-time applications.

```bash
# WebSocket fuzzing with websocat and mutation
echo '{"action":"subscribe","channel":"updates"}' | radamsa | \
  websocat ws://target.com/ws
```

**GraphQL Queries**
Query structure, field names, argument values, and nesting depth. GraphQL's typed schema makes it amenable to generation-based fuzzing.

```bash
# GraphQL field fuzzing
ffuf -u "https://target.com/graphql" -X POST \
  -H "Content-Type: application/json" \
  -d '{"query":"{ FUZZ { id name } }"}' -w graphql-fields.txt
```

**Multipart File Upload Fields**
Beyond the file content itself, fuzz the filename, Content-Type, Content-Disposition, and boundary values in multipart requests. Each component is parsed independently and may have separate validation.

```bash
# Fuzz the filename in a file upload
ffuf -u "https://target.com/upload" -X POST \
  -H "Content-Type: multipart/form-data; boundary=----fuzz" \
  -d '------fuzz\r\nContent-Disposition: form-data; name="file"; filename="FUZZ"\r\nContent-Type: image/png\r\n\r\nFILECONTENT\r\n------fuzz--' \
  -w filename-payloads.txt
```

### Success Metrics and Response Analysis

Effective fuzzing requires defining what constitutes an interesting response:

| Metric | What It Indicates |
|--------|-------------------|
| Unique status codes | New 403/500/405 codes reveal access control or errors |
| Response length anomalies | Different lengths suggest different code paths |
| Timing anomalies | Slow responses may indicate heavy processing or injection |
| Error messages | Stack traces, SQL errors, debug output |
| Header differences | New headers (X-Debug, Server version) in responses |
| Reflection of input | Input appearing in response suggests XSS or injection |

```bash
# ffuf filtering example: hide responses with 4242 bytes (standard "not found" page)
ffuf -u "https://target.com/FUZZ" -w wordlist.txt -fs 4242

# Show only 200 and 302 responses
ffuf -u "https://target.com/FUZZ" -w wordlist.txt -mc 200,302

# Filter by response time (show only responses > 1 second)
ffuf -u "https://target.com/search?q=FUZZ" -w sqli.txt -ft ">1000"
```

### Resource Management

**Threading and Concurrency**

Too many threads overwhelm the target or your own network stack. Start conservatively and increase.

```bash
# ffuf: start with 40 threads (default), increase if target handles it
ffuf -u "https://target.com/FUZZ" -w wordlist.txt -t 40

# For fragile targets, reduce threads and add delay
ffuf -u "https://target.com/FUZZ" -w wordlist.txt -t 10 -p 0.1
```

**Rate Limiting**

Respect rate limits to avoid detection and service disruption. Many tools support request-per-second caps.

```bash
# ffuf rate limiting: 100 requests per second
ffuf -u "https://target.com/FUZZ" -w wordlist.txt -rate 100

# wfuzz rate limiting
wfuzz -z file,wordlist.txt -t 10 --req-delay 0.1 https://target.com/FUZZ
```

**Connection Pooling**

Reusing TCP/TLS connections dramatically improves speed and reduces server load. Most modern tools handle this automatically, but verify with a small test batch.

```bash
# Verify connection reuse with curl verbose output
curl -v --keepalive-time 60 "https://target.com/endpoint" 2>&1 | grep "Re-using"

# ffuf reuses connections by default; verify with:
ffuf -u "https://target.com/FUZZ" -w small_test.txt -t 5 -v 2>&1 | head -20
```

**Proxy Integration**

Route fuzzing traffic through Burp Suite to capture all requests and responses for later analysis:

```bash
# ffuf through Burp proxy
ffuf -u "https://target.com/FUZZ" -w wordlist.txt -x http://127.0.0.1:8080

# wfuzz through Burp proxy
wfuzz -z file,wordlist.txt -p 127.0.0.1:8080:HTTP https://target.com/FUZZ

# curl through Burp proxy
curl -x http://127.0.0.1:8080 -k "https://target.com/test"
```

This is valuable for triage: after a fuzzing campaign identifies interesting responses, review the full request/response pairs in Burp's HTTP history.

### Fuzzing Ethics and Scope

Fuzzing carries inherent risks that require careful scope management:

**Denial of Service Risk**
High-volume fuzzing can exhaust server resources. Large payloads, deeply nested JSON, or regex-triggering inputs can cause ReDoS or memory exhaustion. Always coordinate with the target owner and start with low volume.

**Data Corruption**
Fuzzing write operations (POST, PUT, DELETE) against production systems can create garbage data, delete records, or corrupt state. Use staging environments when possible, or restrict fuzzing to read-only endpoints in production.

**Scope Boundaries**
Fuzzing naturally discovers adjacent endpoints and parameters. Stay within the authorized scope. If fuzzing reveals an out-of-scope system behind a reverse proxy, do not continue testing it.

**Logging and Reproducibility**
Record all fuzzing configurations and results. This enables reproducing findings and demonstrates due diligence if an issue arises.

```bash
# ffuf output to JSON for reproducibility
ffuf -u "https://target.com/FUZZ" -w wordlist.txt \
  -o results.json -of json

# Include command line in a log file
echo "$(date): ffuf -u https://target.com/FUZZ -w wordlist.txt -t 40 -rate 100" >> fuzzing_log.txt
```

**Pre-Engagement Checklist:**
- Confirm fuzzing is explicitly in scope in the Rules of Engagement
- Identify production vs. staging targets and prefer staging for write operations
- Establish emergency contact for service disruption
- Agree on maximum request rates and testing windows
- Document all tools, wordlists, and configurations used

### Tool Comparison

| Feature | Burp Intruder | ffuf | wfuzz | Turbo Intruder |
|---------|--------------|------|-------|----------------|
| Speed | Slow (CE), Medium (Pro) | Fast (1000+ req/s) | Medium (500+ req/s) | Very Fast (30,000+ req/s) |
| Scripting | Limited (payload processing) | None (CLI flags) | Python plugins | Full Python scripting |
| Attack Types | Sniper, Battering Ram, Pitchfork, Cluster Bomb | Single/multi FUZZ keyword | Similar to ffuf | Arbitrary via Python |
| HTTP/2 | Yes (Pro) | Yes | No | Yes |
| GUI | Yes | No (CLI) | No (CLI) | Burp extension (hybrid) |
| Response Analysis | Built-in comparator, grep | Status/size/time filtering | Similar to ffuf | Custom Python logic |
| Learning Curve | Low | Low | Medium | High |
| Best For | Quick targeted fuzzing | Fast directory/param fuzzing | Flexible CLI fuzzing | Race conditions, high-speed |
| Cost | Free (CE limited) / Paid (Pro) | Free | Free | Free (requires Burp) |
| Recursive Fuzzing | No | Yes | No | Via scripting |

**When to Use Each Tool:**

- **Burp Intruder**: Quick one-off fuzzing during manual testing, when you need visual response comparison
- **ffuf**: High-speed directory discovery, parameter fuzzing, any CLI-based workflow
- **wfuzz**: When you need Python-based payload generation or complex filtering
- **Turbo Intruder**: Race conditions, time-sensitive attacks, any scenario requiring >10,000 req/s or custom logic

## Detection & Mitigation Awareness

**Detection Indicators:**
- High request volume from single IP in short timeframe
- Sequential or patterned parameter variations
- Unusual header combinations or values
- Elevated error rates (4xx, 5xx) in web server logs
- WAF alert spikes for known fuzzing patterns

**Evasion Considerations:**
- Distribute requests across time with jitter delays
- Rotate User-Agent strings to avoid signature-based blocking
- Use multiple source IPs if authorized
- Start with small wordlists to gauge detection thresholds before scaling up
- Monitor for soft blocks (CAPTCHAs, rate limit headers) and adjust

## Cross-References

- [Parameter and Input Fuzzing](parameter-and-input-fuzzing.md) -- practical parameter fuzzing techniques
- [Response Analysis and Triage](response-analysis-and-triage.md) -- interpreting and classifying fuzzing results
- [Wordlist Curation](wordlist-curation.md) -- building and maintaining effective fuzzing wordlists
- [Turbo Intruder and High-Speed Fuzzing](turbo-intruder-and-high-speed.md) -- advanced high-speed fuzzing techniques
- [Mutation and Generation Fuzzing](mutation-and-generation-fuzzing.md) -- mutation strategies and generation-based approaches

## References

- OWASP Testing Guide: Fuzzing (https://owasp.org/www-community/Fuzzing)
- ffuf Documentation (https://github.com/ffuf/ffuf)
- wfuzz Documentation (https://wfuzz.readthedocs.io/)
- Burp Suite Intruder Documentation (https://portswigger.net/burp/documentation/desktop/tools/intruder)
- Turbo Intruder (https://github.com/PortSwigger/turbo-intruder)
- The Fuzzing Book (https://www.fuzzingbook.org/)
- James Kettle, "Practical Web Cache Poisoning" (PortSwigger Research)
