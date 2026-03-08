# Brute Force and Credential Stuffing

> **OWASP Mapping:** WSTG-ATHN-03 — Testing for Weak Lock Out Mechanism
> **OWASP Top 10:** A07:2021 — Identification and Authentication Failures
> **CWE:** CWE-307
> **Detection Risk:** High
> **Impact Risk:** Medium

---

## Strategic Overview

Brute force and credential stuffing remain among the most prevalent authentication attacks on web applications. While conceptually simple -- systematically guessing credentials -- the practical execution demands nuance in enumeration, throttle evasion, and payload optimization. Credential stuffing leverages the reality that password reuse rates across services hover between 60-80%, making breached credential databases an attacker's most reliable ammunition. The distinction matters: brute force generates candidates, credential stuffing replays known pairs.

Detection risk is high because these attacks generate anomalous traffic volumes, failed login spikes, and pattern-recognizable request sequences. Skilled attackers mitigate this through distributed infrastructure, timing jitter, and header manipulation -- but the fundamental signal remains observable to well-instrumented defenders.

---

## Technical Deep-Dive

### Username Enumeration via Response Differences

Before attempting password attacks, confirming valid usernames dramatically reduces the search space. Applications frequently leak username validity through:

**Timing-Based Enumeration**

When an application performs password hashing only for valid users, response times diverge measurably:

```
# Valid user: application hashes password then compares (~200ms)
# Invalid user: application returns immediately (~50ms)
```

Burp Intruder can expose this by sorting responses by response time. A consistent timing gap of even 20-30ms across multiple requests indicates username oracle behavior.

**Content-Based Enumeration**

Response body differences are the most common leak:

```
Invalid username:  "Login failed: user not found"
Valid username:    "Login failed: incorrect password"
```

Even subtle differences matter -- varying content lengths, different redirect targets, or distinct error codes embedded in JSON responses.

**Status Code Enumeration**

Some applications return different HTTP status codes:

```
Invalid username: HTTP 200 with error message
Valid username:   HTTP 302 redirect to MFA page (then fails)
```

**Practical Burp Intruder Setup for Username Enumeration**

1. Capture a login request in Proxy and send to Intruder
2. Set the username parameter as the payload position, use a known-bad password
3. Load a username wordlist (SecLists `xato-net-10-million-usernames.txt`)
4. Under Settings > Grep - Extract, add extraction rules for:
   - Error message text
   - Response body length
   - Specific JSON fields (e.g., `error_code`)
5. Under Settings > Grep - Match, add strings like "incorrect password", "account locked"
6. Launch attack and sort by extracted columns to identify valid usernames
7. Check the Response Received / Response Completed columns for timing discrepancies

### Password Brute Force

**Common Password Attacks**

Against confirmed usernames, prioritize statistically likely passwords:

```
# Top candidates by frequency
Password1, Welcome1, [Company]2024, [Season][Year]
P@ssw0rd, Changeme1, [Username]123
```

Effective wordlists ranked by utility:
- `SecLists/Passwords/Common-Credentials/10k-most-common.txt` -- fast initial sweep
- `SecLists/Passwords/Leaked-Databases/rockyou-75.txt` -- targeted subset
- Custom lists: company name variations, city names, sports teams relevant to target

**Credential Stuffing from Breaches**

Credential stuffing uses username:password pairs from previous breaches:

```
# Typical credential file format
user@target.com:Spring2024!
john.doe@target.com:MyP@ssword1
admin@target.com:Welcome123
```

Burp Intruder Pitchfork attack type is essential here -- it pairs each username with its corresponding password from parallel payload lists, unlike Cluster Bomb which tests all combinations.

**Pitchfork Configuration:**
1. Mark both username and password fields as payload positions
2. Payload Set 1: usernames from breach data
3. Payload Set 2: corresponding passwords (same line order)
4. Attack type: Pitchfork (parallel iteration, not cross-product)

### Rate Limit Detection and Bypass

**Detecting Rate Limits**

Send 50-100 rapid login attempts and observe:
- HTTP 429 Too Many Requests responses
- Increasing response delays (tarpit behavior)
- CAPTCHA triggering after N failures
- Account lockout messages
- Connection resets or IP blocks

**Bypass Techniques**

Header manipulation exploits trust in proxy-related headers:

```http
X-Forwarded-For: 127.0.0.1
X-Real-IP: 10.0.0.1
X-Originating-IP: 192.168.1.1
X-Client-IP: 172.16.0.1
X-Remote-IP: 1.2.3.4
X-Remote-Addr: 5.6.7.8
True-Client-IP: 9.10.11.12
```

Rotate values across requests. Some WAFs and rate limiters key on these headers when present.

**Additional bypass strategies:**
- Alternate between login endpoints if multiple exist (`/login`, `/api/v1/auth`, `/api/v2/auth`)
- Add null bytes or whitespace variations to username: `admin%00`, `admin `, ` admin`
- Change request format: URL-encoded to JSON, or vice versa
- Alternate HTTP methods if the endpoint accepts both GET and POST
- Insert successful logins between failed attempts to reset per-account counters

**IP Rotation for Distributed Attacks**

```bash
# Using Hydra with proxychains for rotation
proxychains hydra -L users.txt -P passwords.txt target.com http-post-form \
  "/login:user=^USER^&pass=^PASS^:Invalid credentials"

# Using ffuf with request throttling
ffuf -w credentials.txt:CREDS -u https://target.com/login \
  -X POST -d "user=CREDS" -mr "dashboard" -rate 10 -p 0.5-2.0
```

### Account Lockout Policy Testing

**Determining Lockout Threshold**

Systematically increment failed attempts for a test account, noting the exact failure count that triggers lockout:

```
Attempt 1-3:   "Invalid password" (normal response)
Attempt 4:     "Invalid password" (response time increases)
Attempt 5:     "Account locked. Try again in 30 minutes."
```

**Lockout Bypass Techniques:**
- Test if lockout applies to IP or account (try same account from different IP)
- Check if successful login resets the failure counter
- Test case variations: `Admin` vs `admin` vs `ADMIN` may be separate accounts to the lockout mechanism
- Attempt login via alternative endpoints (mobile API, legacy endpoint, GraphQL)
- Check if account lockout applies to all authentication methods (password, OTP, SSO)

### CAPTCHA Bypass Techniques

- **Missing server-side validation:** Submit request without CAPTCHA parameter entirely
- **Static CAPTCHA reuse:** Solve once, replay the CAPTCHA token across multiple requests
- **CAPTCHA token in response:** Some implementations include the answer in page source or API response
- **OCR-based solving:** Tesseract or cloud OCR services for simple text CAPTCHAs
- **Audio CAPTCHA weaknesses:** Speech-to-text APIs can solve audio challenges
- **reCAPTCHA v2 bypass:** Third-party solving services (2captcha, anti-captcha) integrate with automated tools
- **Remove CAPTCHA parameter:** If the server does not enforce CAPTCHA presence, omitting it may work

### Password Spraying Strategy

Password spraying inverts the brute force model -- test one password against many accounts, then wait before trying the next password. This evades per-account lockout thresholds.

```
Round 1 (T+0min):    Password1       -> user1, user2, user3, ... userN
Round 2 (T+35min):   Welcome2024!    -> user1, user2, user3, ... userN
Round 3 (T+70min):   [Company]123    -> user1, user2, user3, ... userN
```

**Timing considerations:**
- Observe lockout window duration (typically 15-30 minutes)
- Space rounds at 1.5x the lockout window for safety margin
- Use Resource Pool in Burp Intruder to limit concurrent requests and add delays
- Target off-hours to blend with lower traffic volumes

**Burp Resource Pool Configuration:**
1. Intruder > Resource Pool > Create new pool
2. Set maximum concurrent requests to 1
3. Set delay between requests: 500-2000ms with random variation
4. This prevents request flooding that triggers WAF rules

### Tool-Specific Techniques

**Hydra**

```bash
# Basic HTTP POST form brute force
hydra -l admin -P /usr/share/wordlists/rockyou.txt \
  target.com http-post-form \
  "/login:username=^USER^&password=^PASS^:F=Invalid credentials"

# With custom headers and SSL
hydra -L users.txt -P pass.txt -s 443 -S target.com http-post-form \
  "/api/login:user=^USER^&pass=^PASS^:F=401:H=Content-Type: application/json"
```

**Patator**

```bash
# HTTP brute force with response filtering
patator http_fuzz url=https://target.com/login method=POST \
  body='{"user":"FILE0","pass":"FILE1"}' \
  0=users.txt 1=passwords.txt \
  -x ignore:code=401 -x ignore:fgrep='Invalid'
```

**ffuf for Authentication**

```bash
# Credential stuffing with colon-separated file
ffuf -w creds.txt:CRED -u https://target.com/login \
  -X POST -H "Content-Type: application/x-www-form-urlencoded" \
  -d "username=CRED&password=CRED" -mode pitchfork \
  -fr "Invalid" -rate 5
```

---

## Detection & Mitigation Awareness

Defenders typically monitor for:
- Multiple failed logins from a single IP or against a single account
- Geographically impossible login patterns (velocity checks)
- Known breached credential detection (via k-anonymity APIs like HaveIBeenPwned)
- Unusual User-Agent strings or missing browser fingerprint consistency
- Request patterns matching known tool signatures (Hydra, Burp default headers)

**Attacker countermeasures:**
- Use realistic User-Agent strings and maintain header consistency
- Distribute attacks across residential proxy networks
- Introduce human-like timing jitter (not uniform delays)
- Avoid tool-default configurations that produce recognizable patterns

---

## Cross-References

- [Password Reset Flaws](password-reset-flaws.md) -- Chaining enumeration with reset attacks
- [MFA Bypass](mfa-bypass.md) -- Post-authentication brute force against MFA codes
- [Session Management](session-management.md) -- Session behavior after successful brute force
- [SSO Attacks](sso-attacks.md) -- Spraying against centralized SSO endpoints

---

## References

- OWASP Testing Guide: WSTG-ATHN-03
- OWASP Credential Stuffing Prevention Cheat Sheet
- PortSwigger Web Security Academy: Authentication Vulnerabilities
- SecLists Project: Common Credentials
- Burp Suite Documentation: Intruder Attack Types
- NIST SP 800-63B: Digital Identity Guidelines - Authentication
