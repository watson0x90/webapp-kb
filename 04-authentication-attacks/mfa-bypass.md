# MFA Bypass

> **OWASP Mapping:** WSTG-ATHN-11 — Testing Multi-Factor Authentication
> **OWASP Top 10:** A07:2021 — Identification and Authentication Failures
> **CWE:** CWE-304
> **Detection Risk:** Medium
> **Impact Risk:** Critical

---

## Strategic Overview

Multi-factor authentication is positioned as a strong defense against credential-based attacks, yet implementation weaknesses frequently reduce it to a speed bump rather than a barrier. MFA bypass vulnerabilities are particularly impactful because organizations and users operate under the assumption that MFA-protected accounts are secure, often deprioritizing other controls as a result.

The attack surface spans multiple categories: logic flaws that allow step-skipping, insufficient brute force protection on verification codes, response manipulation that fools client-side validation, and architectural weaknesses in session handling around the MFA boundary. Detection risk is moderate -- some bypasses (code brute force) generate observable patterns, while others (flow manipulation, response tampering) produce minimal signal.

---

## Technical Deep-Dive

### Direct Page Access After First Factor

The most fundamental MFA bypass occurs when the application does not enforce MFA completion server-side. After providing valid username and password, the application may issue a session or redirect to the MFA page -- but the authenticated state may already be established.

**Testing Methodology:**

```
1. Log in with valid credentials
2. Application redirects to /mfa-verify
3. Instead of completing MFA, navigate directly to:
   - /dashboard
   - /account
   - /api/user/profile
   - /home
4. If the application serves protected content, MFA is not enforced server-side
```

**Variations:**
- After first-factor authentication, capture the session cookie and use it directly in a new browser/tool without completing MFA
- Check if API endpoints require MFA completion even when the web interface enforces it
- Test if modifying the `mfa_required` parameter or cookie value bypasses the check

**Burp Repeater Approach:**

```
1. Complete first-factor authentication
2. Capture the response (note any session tokens, cookies)
3. Before completing MFA, send requests to protected endpoints using those tokens
4. Check response codes and content -- 200 with data indicates bypass
```

### MFA Code Brute Force

Standard TOTP and SMS codes are 4-6 digits, providing a search space of 10,000 to 1,000,000 combinations. Without adequate rate limiting, this is trivially brute-forceable.

**4-Digit Code (10,000 combinations):**

```
# Burp Intruder setup
Target: POST /mfa/verify
Payload position: code=$$0000$$
Payload type: Numbers (0000-9999, step 1, min/max 4 digits)
```

**6-Digit Code (1,000,000 combinations):**

Direct brute force of 6-digit codes is feasible only if:
- No rate limiting exists
- No account lockout triggers
- Codes have long validity windows (TOTP standard: 30 seconds, but many implementations accept codes for 90-180 seconds)

**Rate Limiting Bypass for Code Brute Force:**

```http
# IP-based rate limit bypass via headers
X-Forwarded-For: [rotating IPs]
X-Real-IP: [rotating IPs]

# Request format variation
POST /mfa/verify (JSON body)
POST /mfa/verify (form-encoded body)
POST /api/v2/mfa/verify (alternate endpoint)
```

**Turbo Intruder for High-Speed Code Testing:**

```python
def queueRequests(target, wordlists):
    engine = RequestEngine(endpoint=target.endpoint,
                          concurrentConnections=30,
                          requestsPerConnection=100,
                          pipeline=True)

    for code in range(0, 1000000):
        engine.queue(target.req, str(code).zfill(6))

def handleResponse(req, interesting):
    if req.status != 403:
        table.add(req)
```

### Response Manipulation

Client-side MFA validation trusts the server response to determine whether to proceed. If the application relies on client-side JavaScript to enforce MFA, modifying the response bypasses it.

**Technique:**

```
1. Submit an incorrect MFA code
2. Intercept the response in Burp Proxy:

Original response:
{"success": false, "message": "Invalid code"}

Modified response:
{"success": true, "message": "Valid code"}

3. Forward the modified response to the browser
4. Client-side JavaScript processes "success": true and redirects to dashboard
```

**Additional response manipulation targets:**
- HTTP status code: Change 403 to 200
- Redirect location: Change `/mfa-verify` to `/dashboard` in 302 response
- JSON boolean fields: `"verified": false` to `"verified": true`
- Error code fields: `"error_code": 1` to `"error_code": 0`

**Burp Match and Replace for Automated Testing:**

```
Proxy > Options > Match and Replace
Type: Response body
Match: "success":false
Replace: "success":true
```

This automatically modifies all matching responses, allowing natural browsing to test if any MFA check is client-side only.

### Backup Code Abuse

Backup codes (recovery codes) are generated during MFA setup as a fallback mechanism. They represent an alternative authentication path with distinct weaknesses.

**Backup Code Characteristics:**
- Typically 8-10 alphanumeric characters
- Usually 8-10 codes generated at setup
- Should be single-use but sometimes are not invalidated
- May not have rate limiting (treated as a different auth flow)

**Testing:**
1. If backup code format is known (e.g., 8 digits), test brute force feasibility
2. Check if backup codes are invalidated after use
3. Test if backup codes work after MFA method change
4. Verify rate limiting on backup code submission endpoint
5. Check if generating new backup codes invalidates old ones

**Backup Code Information Disclosure:**
- Check if backup codes appear in API responses during account settings retrieval
- Look for backup codes in page source, JavaScript files, or local storage
- Test if the backup code generation endpoint can be called without re-authentication

### MFA Fatigue Attacks (Push Notification Spam)

For push-based MFA (Microsoft Authenticator, Duo Push), repeatedly triggering authentication requests can fatigue users into accepting:

```
1. Obtain valid credentials via phishing, breach, or brute force
2. Repeatedly authenticate (every 30-60 seconds)
3. User receives continuous push notifications
4. Eventually, user approves to stop the notifications (especially at night)
```

**In web application testing context:**
- Determine if the application uses push-based MFA
- Test if there is a limit on concurrent push requests
- Check if the application provides "deny and report" functionality
- Verify if number matching or additional context is shown in push notifications

### Pre-MFA Session Token Reuse

Some applications issue session tokens after the first authentication factor, before MFA completion. These tokens may grant partial or full access.

**Testing:**

```
1. Authenticate with username/password
2. Capture all cookies and tokens set after first factor
3. Open a new browser session with these tokens (without completing MFA)
4. Attempt to access:
   - User profile endpoints
   - API endpoints
   - WebSocket connections
   - File download endpoints
5. Document which resources are accessible without MFA completion
```

**Token State Testing:**

```http
# Check session state via API
GET /api/session/status HTTP/1.1
Cookie: session=pre_mfa_token_value

# Response might reveal:
{"authenticated": true, "mfa_completed": false, "role": "admin"}
```

If the application exposes session state, the `mfa_completed` field may be manipulable in the token itself (especially if using JWT or client-side session storage).

### Race Conditions in MFA Verification

Race conditions can allow a single valid MFA code to be used multiple times, or allow verification to succeed when it should fail.

**Scenario 1: Code Reuse via Race**

```
A valid TOTP code should be invalidated after first use.
Send 20 simultaneous requests with the same valid code:

Thread 1-20: POST /mfa/verify {code: "123456"}

If the invalidation check is not atomic, multiple threads
may succeed before the code is marked as used.
```

**Scenario 2: Concurrent Session MFA Bypass**

```
Session A: Complete first factor, receive pre-MFA token
Session B: Complete first factor, receive pre-MFA token
Session A: Complete MFA successfully

Test: Does Session B now also have MFA completed?
(Shared session state vulnerability)
```

**Burp Repeater Group Send (Parallel):**

1. Create 20 duplicate tabs in Repeater with the same valid MFA code
2. Select all tabs and choose "Send group (parallel)"
3. Analyze responses -- multiple 200 OK responses indicate race condition

### Additional MFA Bypass Vectors

**MFA Downgrade:**
- If the application supports multiple MFA methods, test if a weaker method can be selected during verification
- Check if SMS fallback is available when the primary method is app-based
- Test if MFA method can be changed without re-authentication

**MFA Enrollment Bypass:**
- During new account setup, skip the MFA enrollment step by navigating directly to the application
- Check if MFA enrollment can be deferred indefinitely
- Test if an account without MFA configured can access all features

**OAuth/SSO MFA Bypass:**
- If the application supports SSO login, test if SSO bypasses MFA requirements
- Check if linking a social account allows MFA-free login
- Test if API key or personal access token creation bypasses MFA

**Subdomain/Endpoint MFA Inconsistency:**

```
Main app:  app.target.com/dashboard  -- MFA enforced
API:       api.target.com/v1/data    -- MFA not checked
Mobile:    m.target.com/dashboard    -- MFA not enforced
Legacy:    old.target.com/dashboard  -- MFA not implemented
```

---

## Detection & Mitigation Awareness

Defenders monitor for:
- Multiple failed MFA verification attempts (code brute force)
- MFA verification from different IP than initial authentication
- Rapid successive push notification generation (fatigue attacks)
- Access to protected resources without MFA completion in access logs
- Session tokens used from multiple IPs simultaneously

**Testing notes:**
- Coordinate MFA testing with the application owner to avoid account lockouts
- Document the exact MFA implementation type (TOTP, SMS, push, hardware key)
- Test all available MFA methods independently
- Check mobile and API endpoints separately from the web interface

---

## Cross-References

- [Brute Force and Credential Stuffing](brute-force-and-credential-stuffing.md) -- First factor attacks preceding MFA bypass
- [Session Management](session-management.md) -- Pre-MFA and post-MFA session handling
- [OAuth/OIDC Attacks](oauth-oidc-attacks.md) -- OAuth flows that may bypass MFA
- [SSO Attacks](sso-attacks.md) -- SSO-based MFA bypass paths

---

## References

- OWASP Testing Guide: WSTG-ATHN-11
- PortSwigger Web Security Academy: Multi-Factor Authentication Vulnerabilities
- CWE-304: Missing Critical Step in Authentication
- NIST SP 800-63B: Authenticator Assurance Levels
- Mandiant: MFA Bypass Techniques in the Wild
- Microsoft: Defending Against MFA Fatigue Attacks
