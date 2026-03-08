# WAF Identification and Fingerprinting

> **OWASP Mapping:** N/A -- Cross-cutting concern
> **OWASP Top 10:** N/A
> **CWE:** N/A
> **Detection Risk:** Low
> **Impact Risk:** Low

---

## Strategic Overview

Web Application Firewalls are the first line of defense between an attacker and the target application. Identifying the WAF vendor, version, and configuration before launching any attack payloads is critical for two reasons: it prevents wasted effort on payloads that will be blocked, and it reduces the risk of triggering alerts that could lead to IP bans or incident response. A methodical WAF identification phase allows testers to select vendor-specific bypass techniques and tailor their approach accordingly.

WAF identification is a low-detection activity when performed passively through header analysis and behavioral observation. Active fingerprinting with tools like wafw00f generates slightly more noise but remains below most alert thresholds since the requests resemble normal web traffic.

---

## Technical Deep-Dive

### Why WAF Identification Matters

1. **Payload selection** -- Different WAFs have different rule sets and bypass weaknesses
2. **Rate limit awareness** -- Knowing the WAF helps predict when rate limiting will kick in
3. **Evasion strategy** -- Vendor-specific encoding and mutation techniques vary significantly
4. **Scope validation** -- Confirms whether WAF is in blocking or detection-only mode
5. **Architecture mapping** -- Distinguishes CDN, WAF, reverse proxy, and load balancer layers

### Common WAF Vendors and Their Signatures

#### Cloudflare

Cloudflare is one of the most widely deployed WAF/CDN solutions. Detection indicators:

- **Response headers**: `cf-ray`, `cf-cache-status`, `cf-request-id`, `server: cloudflare`
- **Challenge pages**: JavaScript challenge (5-second wait page), CAPTCHA challenge
- **Cookies**: `__cfduid`, `__cf_bm`, `cf_clearance`
- **Error pages**: Cloudflare-branded 1xxx error codes (1006, 1010, 1015 for rate limiting)
- **IP ranges**: Published at https://www.cloudflare.com/ips/

```
HTTP/1.1 403 Forbidden
Server: cloudflare
cf-ray: 7a1b2c3d4e5f6g-LAX
cf-cache-status: DYNAMIC
```

#### AWS WAF

Amazon Web Services WAF operates in front of CloudFront, ALB, or API Gateway:

- **Response headers**: `x-amzn-requestid`, `x-amz-cf-id`, `x-amz-cf-pop`
- **403 patterns**: Generic 403 page with no server identification or AWS-branded error
- **Behavior**: Often returns 403 with minimal body content
- **Rate limiting**: Returns 429 with `retry-after` header

```
HTTP/1.1 403 Forbidden
x-amzn-RequestId: a1b2c3d4-e5f6-7890-abcd-ef1234567890
Content-Type: text/html
```

#### Akamai (Kona Site Defender / App & API Protector)

- **Response headers**: `Server: AkamaiGHost`, `X-Akamai-Transformed`
- **Error pages**: Reference number in error page (e.g., "Reference #18.abcdef17.1234567890.abcdef")
- **Cookies**: `AKA_A2`, `akamai_generated_*`, `bm_sz`, `_abck`
- **Bot management**: Akamai Bot Manager sets `_abck` and `bm_sz` cookies

```
HTTP/1.1 403 Forbidden
Server: AkamaiGHost
Content-Type: text/html
<!-- Reference #18.3f2b1c0a.1709123456.1a2b3c -->
```

#### Imperva / Incapsula

- **Response headers**: `X-CDN: Imperva`, `X-Iinfo`
- **Cookies**: `visid_incap_*`, `incap_ses_*`, `___utmvc`
- **Error pages**: Imperva-branded block page with incident ID
- **CAPTCHA**: Custom CAPTCHA challenge page with Imperva branding
- **DNS**: CNAME to `*.incapdns.net`

#### F5 BIG-IP ASM

- **Cookies**: `BIGipServer*` (contains encoded pool member info), `TS*` cookies
- **Response headers**: `Server: BigIP` or `BIG-IP`
- **Error pages**: Custom block page with support ID
- **Behavior**: Connection reset on malicious requests (TCP RST)

```
Set-Cookie: BIGipServerpool_web=1234567890.20480.0000; path=/; Httponly; Secure
```

#### ModSecurity (Open Source)

- **Response headers**: `Server: Apache/2.4.x (ModSecurity)` or similar
- **Error pages**: Default Apache 403 page or custom error with ModSecurity mention
- **Behavior**: OWASP Core Rule Set (CRS) patterns -- paranoia levels 1-4
- **Detection**: Anomaly scoring vs traditional mode affects bypass approach

#### Sucuri WAF

- **Response headers**: `Server: Sucuri/Cloudproxy`, `X-Sucuri-ID`
- **DNS**: CNAME to `*.sucuridns.com`
- **Error pages**: Sucuri-branded block page with "Access Denied - Sucuri Website Firewall"
- **Cookies**: `sucuri_cloudproxy_uuid_*`

#### Barracuda WAF

- **Cookies**: `barra_counter_session`, `BNI__BARRACUDA_LB_COOKIE`
- **Response headers**: `Server: Barracuda`
- **Error pages**: Barracuda-branded block page

### Automated WAF Detection with wafw00f

wafw00f is the standard tool for WAF fingerprinting:

```bash
# Basic scan
wafw00f https://target.com

# Verbose output with all checks
wafw00f -v https://target.com

# Test all WAFs (don't stop at first match)
wafw00f -a https://target.com

# List all detectable WAFs
wafw00f -l

# Output to file
wafw00f https://target.com -o results.json -f json
```

**Interpreting wafw00f output:**

```
[*] Checking https://target.com
[+] The site https://target.com is behind Cloudflare (Cloudflare Inc.)
[~] Number of requests: 6
```

- `[+]` -- Positive identification with confidence
- `[-]` -- No WAF detected (or WAF is transparent)
- `[~]` -- Generic detection (WAF present but vendor unknown)

### Manual WAF Detection Techniques

#### Response Header Analysis

```bash
# Capture all response headers
curl -sI https://target.com
curl -sI https://target.com/nonexistent-page-12345

# Look for WAF-specific headers
curl -s -D - https://target.com -o /dev/null | grep -iE "server|x-cdn|x-waf|x-firewall|cf-|akamai|incap|sucuri|barracuda"
```

#### Cookie Analysis

```bash
# Collect cookies and check for WAF signatures
curl -s -c - https://target.com | grep -iE "cf_|incap_|visid_|BIGip|barra_|_abck|bm_sz|sucuri"
```

#### Error Page Analysis

Trigger a WAF block intentionally with a known-bad payload and examine the response:

```bash
# Trigger with obvious SQLi
curl -s "https://target.com/?id=1' OR 1=1--"

# Trigger with XSS
curl -s "https://target.com/?q=<script>alert(1)</script>"

# Trigger with path traversal
curl -s "https://target.com/../../etc/passwd"
```

Compare the block page against known WAF error page templates.

#### Behavioral Pattern Analysis

Different WAFs respond differently to malicious input:

| WAF | Typical Block Response | Distinguishing Feature |
|-----|----------------------|----------------------|
| Cloudflare | 403 + challenge page | cf-ray header, 1xxx errors |
| AWS WAF | 403 minimal body | x-amzn-requestid header |
| Akamai | 403 + reference number | AkamaiGHost server header |
| Imperva | 403 + incident ID | incap_ses cookies |
| F5 BIG-IP | TCP RST or custom 403 | BIGipServer cookies |
| ModSecurity | 403 Apache default | Anomaly score behavior |

### WAF Behavior Mapping

After identification, map what triggers the WAF:

```
1. Send baseline request (normal traffic) -- should pass
2. Add single SQL keyword (SELECT) -- does it block?
3. Add SQL operator (OR 1=1) -- does it block?
4. Add XSS tag (<script>) -- does it block?
5. Add path traversal (../) -- does it block?
6. Send rapid requests (10/sec) -- rate limited?
7. Send oversized request body -- does it block?
8. Send unusual Content-Type -- does it block?
```

This mapping reveals the WAF's rule granularity and helps identify gaps.

### Testing WAF Mode: Blocking vs Detection-Only

Many WAFs are deployed in detection-only (monitoring) mode, especially during initial rollout:

- **Blocking mode**: Requests are actively rejected (403, 406, 429, or connection reset)
- **Detection mode**: Requests pass through but are logged; responses are normal

To test: send a clearly malicious payload and check if the response contains the expected application behavior (detection-only) or a block page (blocking mode).

### CDN vs WAF vs Both

A common architecture combines CDN and WAF functionality:

- **CDN only** (e.g., plain CloudFront): Caches and distributes content, no payload inspection
- **WAF only** (e.g., ModSecurity on origin): Inspects traffic at the origin server
- **CDN + WAF** (e.g., Cloudflare, Akamai): Both caching/distribution and payload inspection
- **CDN + separate WAF**: Traffic flows CDN -> WAF -> Origin

Identifying the architecture helps determine whether bypassing the CDN (finding the origin IP) also bypasses the WAF.

### Nmap WAF Detection Scripts

```bash
# WAF detection
nmap -p 443 --script http-waf-detect target.com

# WAF fingerprinting
nmap -p 443 --script http-waf-fingerprint target.com

# Combined with service detection
nmap -sV -p 80,443 --script http-waf-detect,http-waf-fingerprint target.com
```

### WhatWaf Tool

```bash
# Basic scan
whatwaf -u "https://target.com/?id=1"

# With custom payloads
whatwaf -u "https://target.com/?id=1" --tamper random_agent,base64encode

# Force SSL
whatwaf -u "https://target.com/?id=1" --force-ssl
```

### Burp Suite Approach

1. **Passive header analysis**: In Proxy history, examine response headers for WAF signatures
2. **Incremental testing**: Start with benign requests and gradually add malicious elements to map WAF trigger points
3. **Response comparison**: Use Comparer to diff responses between blocked and allowed requests
4. **Extensions**: Install "WAF Detect" or "Bypass WAF" extensions from BApp Store

---

## Detection & Mitigation Awareness

WAF identification itself generates minimal detection signals:

- **Low risk**: Passive header analysis, cookie inspection, DNS lookups
- **Medium risk**: Active probing with wafw00f (sends ~6-10 crafted requests)
- **Higher risk**: Deliberately triggering WAF blocks to analyze error pages

Most WAFs do not alert on fingerprinting attempts since the requests resemble normal traffic or common vulnerability scanners that produce high volumes of false positives.

**Mitigations that defenders deploy:**
- Strip or genericize WAF-identifying headers
- Custom error pages that don't reveal WAF vendor
- Rate limiting on repeated 403-triggering requests

---

## Cross-References

- [Technology Fingerprinting](../02-reconnaissance/technology-fingerprinting.md) -- Broader technology stack identification including WAF
- [Encoding Bypass](encoding-bypass.md) -- Encoding techniques to bypass identified WAFs
- [Payload Mutation](payload-mutation.md) -- Mutating payloads based on WAF vendor
- [Filter Circumvention](filter-circumvention.md) -- Protocol-level bypass techniques

---

## References

- wafw00f: https://github.com/EnableSecurity/wafw00f
- WhatWaf: https://github.com/Ekultek/WhatWaf
- Nmap NSE http-waf-detect: https://nmap.org/nsedoc/scripts/http-waf-detect.html
- Cloudflare IP Ranges: https://www.cloudflare.com/ips/
- OWASP WAF Evaluation Criteria: https://owasp.org/www-project-web-application-firewall-evaluation-criteria/
