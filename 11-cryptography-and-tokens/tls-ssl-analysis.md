# TLS/SSL Configuration Analysis

> **OWASP Mapping:** WSTG-CRYP-01 — Testing for Weak Transport Layer Security
> **OWASP Top 10:** A02:2021 — Cryptographic Failures
> **CWE:** CWE-326 (Inadequate Encryption Strength)
> **Detection Risk:** Low
> **Impact Risk:** Medium

---

## Strategic Overview

Transport Layer Security (TLS) is the foundation of secure web communication. Misconfigured TLS exposes applications to passive eavesdropping, active man-in-the-middle attacks, and protocol downgrade exploits. Testing TLS configuration is one of the first steps in any web application assessment because weaknesses here undermine every other security control that depends on confidential transport.

Key areas of concern include deprecated protocol versions, weak cipher suites, certificate validation failures, missing HTTP Strict Transport Security (HSTS), and mixed content that leaks data over plaintext channels. Many historical TLS vulnerabilities (BEAST, POODLE, Heartbleed) remain relevant because legacy servers persist in production environments.

## Technical Deep-Dive

### TLS Version Testing

**Deprecated versions (must be disabled):**

| Version  | Status       | Key Weakness                           |
|----------|-------------|----------------------------------------|
| SSL 2.0  | Prohibited   | Fundamentally broken, no remediation   |
| SSL 3.0  | Prohibited   | POODLE attack (CVE-2014-3566)          |
| TLS 1.0  | Deprecated   | BEAST, no AEAD ciphers, RFC 8996       |
| TLS 1.1  | Deprecated   | No modern ciphers, RFC 8996            |

**Current versions:**

- **TLS 1.2** — Still acceptable when configured with AEAD cipher suites (AES-GCM, ChaCha20-Poly1305). Disable CBC-mode ciphers where possible.
- **TLS 1.3** — Preferred. Removes RSA key exchange, CBC mode, and legacy algorithms by design. Only five cipher suites are defined, all AEAD.

```bash
# Test for deprecated versions with testssl.sh
testssl.sh --protocols https://target.com

# Nmap version check
nmap --script ssl-enum-ciphers -p 443 target.com

# OpenSSL manual probing
openssl s_client -connect target.com:443 -tls1
openssl s_client -connect target.com:443 -tls1_1
openssl s_client -connect target.com:443 -tls1_2
openssl s_client -connect target.com:443 -tls1_3
```

### Cipher Suite Analysis

**Weak ciphers to flag:**

- **RC4** — Biased output bytes enable plaintext recovery (CVE-2013-2566).
- **DES / 3DES** — 64-bit block size vulnerable to Sweet32 (CVE-2016-2183).
- **Export-grade** — 40-bit or 56-bit keys; trivially brute-forced (FREAK, Logjam).
- **NULL ciphers** — No encryption at all; authentication only.
- **Anonymous key exchange** — No server authentication (ADH, AECDH).
- **CBC-mode in TLS 1.0** — Vulnerable to BEAST; acceptable in TLS 1.2 with mitigation but AEAD preferred.

**Preferred cipher suites:**

- `TLS_AES_256_GCM_SHA384` (TLS 1.3)
- `TLS_CHACHA20_POLY1305_SHA256` (TLS 1.3)
- `TLS_AES_128_GCM_SHA256` (TLS 1.3)
- `ECDHE-ECDSA-AES256-GCM-SHA384` (TLS 1.2)
- `ECDHE-RSA-AES256-GCM-SHA384` (TLS 1.2)
- `ECDHE-RSA-CHACHA20-POLY1305` (TLS 1.2)

```bash
# Full cipher enumeration
testssl.sh --cipher-per-proto https://target.com

# sslyze cipher scan
sslyze --regular target.com:443

# sslscan
sslscan target.com
```

### Certificate Validation

Test for the following certificate issues:

- **Expiration** — Expired certificates cause browser warnings and indicate poor lifecycle management.
- **Hostname mismatch** — The Common Name (CN) or Subject Alternative Name (SAN) does not match the requested domain.
- **Self-signed certificates** — No chain of trust; acceptable only in development.
- **Incomplete certificate chain** — Missing intermediate CA certificates cause validation failures on some clients.
- **Revoked certificates** — Check OCSP and CRL endpoints.
- **Weak signature algorithms** — SHA-1 signed certificates are deprecated.
- **Short RSA keys** — RSA keys below 2048 bits are considered weak. ECDSA keys should be 256 bits or higher.

```bash
# Certificate details
testssl.sh --server-defaults https://target.com

# Check certificate chain
openssl s_client -connect target.com:443 -showcerts

# Check expiration
echo | openssl s_client -connect target.com:443 2>/dev/null | openssl x509 -noout -dates

# Check SANs
echo | openssl s_client -connect target.com:443 2>/dev/null | openssl x509 -noout -ext subjectAltName
```

### Certificate Transparency Monitoring

Certificate Transparency (CT) logs provide a public record of all certificates issued for a domain. Monitor these logs to detect:

- Unauthorized certificate issuance (rogue CA, compromised CA account)
- Shadow IT subdomains with certificates issued outside normal processes
- Phishing domains using look-alike certificates

Use crt.sh, Google CT search, or Censys to query CT logs for a target domain.

### HSTS Testing

HTTP Strict Transport Security forces browsers to use HTTPS for all subsequent requests. Test for:

| Attribute         | Requirement                                      |
|-------------------|--------------------------------------------------|
| Presence          | `Strict-Transport-Security` header must exist     |
| `max-age`         | Minimum 31536000 (1 year) for production          |
| `includeSubDomains` | Should be set if all subdomains support HTTPS   |
| `preload`         | Required for HSTS preload list submission          |

```bash
# Check HSTS header
curl -sI https://target.com | grep -i strict-transport-security

# testssl.sh HSTS check
testssl.sh --headers https://target.com
```

**Common HSTS issues:**
- Header only sent over HTTP (browsers ignore HSTS on plaintext connections).
- Very short `max-age` (e.g., 300 seconds) providing minimal protection.
- Missing `includeSubDomains` allowing subdomain-based SSL stripping.

### Mixed Content Detection

When an HTTPS page loads resources (scripts, stylesheets, images, iframes) over HTTP, this creates mixed content. Active mixed content (scripts, iframes) is blocked by modern browsers, but passive mixed content (images) may still load, leaking information through URLs.

Test by:
1. Browsing the application through Burp Proxy and filtering for HTTP requests originating from HTTPS pages.
2. Checking browser developer console for mixed content warnings.
3. Reviewing page source for hardcoded `http://` resource URLs.

### SSL Stripping

SSL stripping (Moxie Marlinspike, 2009) intercepts the initial HTTP request before the redirect to HTTPS, rewriting all subsequent HTTPS links to HTTP. The attacker proxies between the victim (HTTP) and server (HTTPS).

**Testing:**
- Verify the application redirects HTTP to HTTPS with a 301 (not 302).
- Confirm HSTS is set with adequate `max-age`.
- Check if the domain is on the HSTS preload list (hstspreload.org).
- Test with tools like sslstrip or mitmproxy to confirm HSTS prevents downgrade.

### Historical TLS Vulnerabilities

| Vulnerability | CVE             | Still Relevant?  | Condition                              |
|--------------|-----------------|------------------|----------------------------------------|
| BEAST        | CVE-2011-3389   | Rare             | TLS 1.0 + CBC cipher required          |
| POODLE       | CVE-2014-3566   | Yes              | SSL 3.0 enabled (TLS POODLE: CBC in TLS) |
| CRIME        | CVE-2012-4929   | Rare             | TLS compression enabled                |
| BREACH       | CVE-2013-3587   | Yes              | HTTP compression + reflected user input |
| Heartbleed   | CVE-2014-0160   | Rare             | OpenSSL 1.0.1 through 1.0.1f           |
| FREAK        | CVE-2015-0204   | Rare             | Export-grade RSA cipher support         |
| Logjam       | CVE-2015-4000   | Moderate         | 512/1024-bit DHE parameters            |
| ROBOT        | CVE-2017-13099  | Moderate         | RSA key exchange with PKCS#1 v1.5      |
| Raccoon      | CVE-2020-1968   | Rare             | DH key exchange timing side-channel    |

**BREACH remains the most practically exploitable** because it targets HTTP compression (gzip), which most servers enable, combined with reflected user input in responses. Mitigation requires disabling HTTP compression for sensitive responses or using CSRF tokens that change per request.

### TLS 1.3 0-RTT Replay Risks

TLS 1.3 supports 0-RTT (early data) for reduced latency on resumed connections. However, 0-RTT data lacks replay protection. An attacker who captures a ClientHello with early data can replay it, potentially duplicating state-changing requests.

**Testing considerations:**
- Check if the server accepts 0-RTT data (`Early data was accepted` in OpenSSL output).
- Determine if state-changing endpoints (POST, PUT, DELETE) can be reached via 0-RTT.
- Replay a captured 0-RTT handshake and observe whether the server processes the request twice.

```bash
# Test 0-RTT support
openssl s_client -connect target.com:443 -tls1_3 -early_data payload.txt
```

### Interpreting testssl.sh Output

A typical testssl.sh run produces sections for protocols, ciphers, server preferences, server defaults (certificate), HTTP headers, and known vulnerabilities. Key items to report:

- **RED findings** — Critical issues: deprecated protocols, weak ciphers, known vulnerabilities.
- **YELLOW findings** — Warnings: suboptimal configurations, short HSTS max-age.
- **GREEN findings** — Acceptable configurations.
- Protocol support summary shows exactly which versions are offered.
- The "Testing vulnerabilities" section runs specific checks for BEAST, POODLE, Heartbleed, CCS injection, Ticketbleed, ROBOT, and others.

```bash
# Comprehensive scan with HTML report
testssl.sh --html --severity HIGH https://target.com

# JSON output for automated processing
testssl.sh --jsonfile results.json https://target.com

# Test specific vulnerability
testssl.sh --heartbleed --poodle --robot https://target.com
```

### Reporting TLS Findings

When documenting TLS findings, categorize by severity:

**Critical:**
- SSL 2.0 or SSL 3.0 enabled
- Heartbleed vulnerable (CVE-2014-0160)
- ROBOT attack possible (RSA key exchange with PKCS#1 v1.5)
- NULL cipher suites accepted
- Anonymous key exchange accepted
- Expired or revoked certificate on production system

**High:**
- TLS 1.0 enabled
- Export-grade cipher suites accepted
- RC4 cipher suites accepted
- Self-signed certificate in production
- Certificate hostname mismatch

**Medium:**
- TLS 1.1 enabled (deprecated but not as exploitable as 1.0)
- DES / 3DES cipher suites accepted (Sweet32)
- HSTS header missing entirely
- Mixed content on sensitive pages
- Certificate chain incomplete
- Weak RSA key (1024-bit)
- DHE parameters under 2048 bits (Logjam risk)

**Low / Informational:**
- CBC-mode ciphers in TLS 1.2 (AEAD preferred but CBC not directly exploitable here)
- HSTS max-age below recommended 1 year
- HSTS missing `includeSubDomains` or `preload`
- SHA-1 intermediate certificate (most browsers no longer trust)
- Server does not enforce cipher suite order (server preference)
- TLS 1.3 0-RTT enabled on non-idempotent endpoints

### Automation and CI/CD Integration

For organizations seeking continuous TLS monitoring, recommend:

```bash
# testssl.sh in CI/CD pipeline with exit code on findings
testssl.sh --severity HIGH --warnings batch --jsonfile results.json https://target.com
# Returns non-zero exit code if HIGH severity findings exist

# sslyze with JSON output for parsing
sslyze --json_out results.json target.com:443

# Nmap scripted scan suitable for automation
nmap -p 443 --script ssl-enum-ciphers -oX results.xml target.com
```

Integrate these scans into deployment pipelines so that TLS regressions (re-enabling deprecated protocols, adding weak ciphers) are caught before reaching production.

## Detection & Mitigation Awareness

TLS scanning is passive from the defender's perspective. The tester is simply completing TLS handshakes, which generates normal connection logs. Detection is unlikely unless:

- The tester probes many cipher suites rapidly (IDS signature for ssl-enum-ciphers).
- Repeated failed handshakes from deprecated protocol attempts appear in server logs.
- A high volume of connections from the same IP to port 443 in a short window triggers rate-based IDS rules.

**Defender detection opportunities:**
- Monitor for multiple TLS handshakes with different protocol versions from the same source in rapid succession.
- Alert on successful handshakes using deprecated protocols (TLS 1.0/1.1) — these should not occur if the server is properly configured.
- Web application firewalls (WAFs) generally do not inspect TLS handshake parameters, so WAF-based detection is not applicable.

**Mitigation recommendations to include in reports:**
- Disable TLS 1.0 and 1.1 (reference RFC 8996).
- Remove all non-AEAD cipher suites from TLS 1.2 configuration.
- Deploy HSTS with `max-age=31536000; includeSubDomains; preload`.
- Automate certificate renewal (Let's Encrypt / ACME protocol).
- Disable TLS compression.
- Disable 0-RTT or ensure idempotency for early data endpoints.
- Use Certificate Transparency monitoring to detect unauthorized issuance.
- Configure server cipher suite preference order (server-side ordering).
- Use Mozilla SSL Configuration Generator for server-specific hardened configurations.

## Cross-References

- [Active Reconnaissance](../02-reconnaissance/active-recon.md) — TLS scanning during reconnaissance phase

## References

- OWASP WSTG: Testing for Weak Transport Layer Security (WSTG-CRYP-01)
- RFC 8996: Deprecating TLS 1.0 and TLS 1.1
- RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3
- testssl.sh Documentation: https://testssl.sh/
- Mozilla SSL Configuration Generator: https://ssl-config.mozilla.org/
- Qualys SSL Labs: https://www.ssllabs.com/ssltest/
- HSTS Preload List: https://hstspreload.org/
