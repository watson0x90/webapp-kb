# Cookie Security Testing

> **OWASP Mapping:** WSTG-SESS-01 — Testing for Cookie Attributes
> **OWASP Top 10:** A02:2021 — Cryptographic Failures
> **CWE:** CWE-614 (Sensitive Cookie in HTTPS Session Without 'Secure' Attribute)
> **Detection Risk:** Low
> **Impact Risk:** Medium

---

## Strategic Overview

Cookies remain the dominant mechanism for maintaining state in web applications. Session cookies, authentication tokens, user preferences, and tracking identifiers all transit through cookie headers on every request. Misconfigured cookie attributes can expose session tokens to network interception, cross-site scripting theft, cross-site request forgery, and unauthorized access from sibling subdomains.

Cookie security testing is a checklist-driven activity that examines each cookie attribute against security best practices. While individual missing attributes may seem low-severity, their combination determines the overall attack surface. A session cookie that lacks both the Secure and HttpOnly flags, for instance, is simultaneously vulnerable to network interception and XSS-based theft.

## Technical Deep-Dive

### Cookie Attribute Testing Checklist

#### Secure Flag

The `Secure` attribute instructs the browser to only send the cookie over HTTPS connections. Without it, the cookie will be transmitted in plaintext on any HTTP request to the same domain.

**Testing:**
1. Examine `Set-Cookie` response headers in Burp HTTP history.
2. Check whether the `Secure` flag is present on all session and authentication cookies.
3. Attempt to access the application over HTTP and verify the cookie is not sent.

**Impact:** Without the Secure flag, an attacker performing a man-in-the-middle attack on a network (public Wi-Fi, ARP spoofing) can capture session cookies from any HTTP request the browser makes to the domain, even if the main application uses HTTPS. A single HTTP request (triggered by an image tag, redirect, or mixed content) is sufficient.

```
Set-Cookie: session=abc123; Secure; HttpOnly; Path=/
```

#### HttpOnly Flag

The `HttpOnly` attribute prevents JavaScript from accessing the cookie via `document.cookie`. This mitigates XSS-based session theft.

**Testing:**
1. Check `Set-Cookie` headers for the `HttpOnly` flag.
2. If missing, verify exploitability by executing `document.cookie` in the browser console and confirming the session cookie appears.
3. Note that HttpOnly does not prevent the cookie from being sent with requests initiated by JavaScript (XMLHttpRequest, fetch); it only prevents direct reading of the cookie value.

**Limitations:** HttpOnly does not protect against:
- CSRF attacks (the cookie is still sent automatically).
- Session fixation (the attacker sets the cookie, not reads it).
- XSS attacks that proxy requests through the victim's browser (the attacker does not need the cookie value if they can make requests with it).

#### SameSite Attribute

The `SameSite` attribute controls whether the cookie is sent with cross-origin requests. This is a defense against CSRF and some information leakage attacks.

| Value    | Behavior                                                        | CSRF Protection |
|----------|----------------------------------------------------------------|-----------------|
| `Strict` | Cookie only sent on same-site requests. Not sent on any cross-site navigation, including top-level GET from external links. | Strong |
| `Lax`    | Cookie sent on same-site requests and top-level cross-site GET navigations (clicking a link). Not sent on cross-site POST, iframe, or AJAX. | Moderate |
| `None`   | Cookie sent on all requests, including cross-site. Requires the `Secure` attribute. | None |

**Testing:**
1. Check the `SameSite` attribute value on session cookies.
2. If `SameSite=None`, verify the `Secure` flag is also set (required by browsers).
3. If `SameSite` is absent, note that modern browsers default to `Lax` (Chrome 80+, Firefox 86+, Edge 80+).
4. Test cross-site request scenarios to verify the declared behavior.

**Key consideration:** `SameSite=Lax` still permits CSRF via GET requests that trigger state changes. If the application processes sensitive actions on GET endpoints, `Lax` is insufficient.

#### Domain Scope

The `Domain` attribute specifies which hosts receive the cookie. Overly broad domain settings leak cookies to unrelated subdomains.

**Testing:**
1. Check the `Domain` attribute on session cookies.
2. If set to `.example.com`, the cookie is sent to all subdomains: `app.example.com`, `blog.example.com`, `legacy.example.com`, etc.
3. If any subdomain is compromised or runs untrusted code, it can read and exfiltrate the session cookie.
4. A cookie without a `Domain` attribute is only sent to the exact host that set it (most restrictive, preferred).

**Finding example:**
```
Set-Cookie: session=abc123; Domain=.example.com
```
This cookie is sent to every subdomain. If `blog.example.com` runs a WordPress instance with an XSS vulnerability, the attacker can steal the session cookie for `app.example.com`.

#### Path Scope

The `Path` attribute restricts the cookie to a specific URL path. While it seems like a security boundary, browsers do not enforce path isolation as a security mechanism.

**Testing:**
1. Note the `Path` value on session cookies.
2. Path restriction can be bypassed via iframe navigation or the `window.location` API.
3. Path is useful for organizational purposes but should not be relied upon for security isolation.

#### Expires / Max-Age

These attributes determine cookie lifetime. Cookies without either attribute are session cookies (deleted when the browser closes). Cookies with `Expires` or `Max-Age` persist on disk.

**Testing:**
1. Check whether session cookies have `Expires` or `Max-Age` set.
2. Persistent session cookies survive browser restarts, increasing the window for theft from shared computers.
3. Excessively long lifetimes (months, years) for authentication cookies are a finding.
4. Verify that server-side session expiration is enforced independently of cookie lifetime.

**Example finding:**
```
Set-Cookie: auth_token=xyz; Max-Age=31536000; Path=/
```
This authentication cookie persists for one year, providing a large window for cookie theft from disk, browser sync, or shared devices.

### Cookie Naming Conventions and Information Disclosure

Cookie names themselves can reveal technology stack information:

| Cookie Name         | Technology Indicated       |
|--------------------|---------------------------|
| `JSESSIONID`       | Java (Tomcat, JBoss)       |
| `PHPSESSID`        | PHP                        |
| `ASP.NET_SessionId`| ASP.NET                    |
| `connect.sid`      | Node.js (Express)          |
| `_rails_session`   | Ruby on Rails              |
| `csrftoken`        | Django                     |
| `laravel_session`  | Laravel (PHP)              |
| `wp-settings-*`    | WordPress                  |

While not a direct vulnerability, technology fingerprinting aids attackers in selecting targeted exploits. Custom session cookie names reduce this information leakage.

### Cookie Encryption and Encoding Analysis

Examine cookie values for:

1. **Base64-encoded data** — Decode and check for plaintext user information, roles, or session data.
2. **URL-encoded data** — Decode and inspect for structured data.
3. **Serialized objects** — Java serialized objects (starting with `rO0AB`), PHP serialized data (`a:`, `O:`, `s:` prefixes), or .NET ViewState can lead to deserialization attacks.
4. **Encrypted values** — If the cookie appears encrypted, test for ECB mode patterns or padding oracle vulnerabilities (see weak-cryptography.md).
5. **JSON/JWT** — JSON Web Tokens in cookies should be tested per JWT attack methodology.

```python
# Quick cookie value analysis
import base64
import urllib.parse

cookie = "dXNlcj1hZG1pbiZyb2xlPW1hbmFnZXI="
# Try base64 decode
try:
    decoded = base64.b64decode(cookie).decode()
    print(f"Base64 decoded: {decoded}")
except:
    pass

# Try URL decode
decoded = urllib.parse.unquote(cookie)
if decoded != cookie:
    print(f"URL decoded: {decoded}")
```

### Cookie Manipulation for Privilege Escalation

If cookie values contain role or permission information (even encrypted), test for:

1. **Direct manipulation** — Change `role=user` to `role=admin` in plaintext cookies.
2. **Bit flipping** — In CBC-mode encrypted cookies, flipping specific ciphertext bits predictably alters the corresponding plaintext block. Target bytes that control roles or permissions.
3. **Type confusion** — Change data types in serialized cookie values (e.g., boolean `true` to the string `"true"` or integer `0` to string `"0"`).
4. **Truncation** — Remove trailing portions of the cookie value and observe application behavior. Some applications fail open when cookie data is incomplete.

### Cookie-Based Authentication Weaknesses

Some applications implement authentication entirely through cookies without server-side session state:

- **Stateless cookies** — All session data stored in the cookie itself (encrypted or signed). If the signing key is weak or the encryption is flawed, the entire authentication mechanism is compromised.
- **Remember me tokens** — Long-lived authentication cookies that bypass normal session management. Test whether these tokens are invalidated on password change.
- **Cookie-only authentication** — No additional verification (no CSRF token, no re-authentication for sensitive actions). Combined with missing SameSite, this enables CSRF attacks.

### Cookie Jar Isolation

Modern browsers implement varying degrees of cookie jar isolation:

- **Incognito/private mode** — Separate cookie jar, cleared on window close.
- **Container tabs** (Firefox) — Each container has an isolated cookie jar.
- **Third-party cookie blocking** — Increasingly aggressive; Chrome's Privacy Sandbox, Safari's ITP.

Test whether the application functions correctly when:
- Third-party cookies are blocked (relevant for embedded widgets, SSO flows, payment processors).
- Cookie jar partitioning is enforced (CHIPS — Cookies Having Independent Partitioned State).

### Third-Party Cookie Implications

If the application sets or relies on third-party cookies:

1. **Tracking cookies** — While not a security vulnerability, they may raise compliance issues (GDPR, ePrivacy Directive).
2. **SSO dependencies** — Single sign-on flows that rely on third-party cookies will break as browsers phase out third-party cookie support.
3. **Cross-origin API calls** — APIs on different subdomains that require cookies need `SameSite=None; Secure`, which may not work in all browsers.

### Cookie Prefixes

Modern browsers support cookie name prefixes that enforce security attributes:

- `__Secure-` prefix — Browser only accepts the cookie if set with `Secure` attribute over HTTPS.
- `__Host-` prefix — Browser requires `Secure` attribute, no `Domain` attribute, and `Path=/`. Provides the strongest cookie isolation.

Test whether the application uses these prefixes for session cookies. Their absence is not a vulnerability but their presence is a defense-in-depth indicator.

### Burp Suite Techniques

- **HTTP History** — Sort by `Set-Cookie` header presence. Review each unique cookie for attribute completeness.
- **Response Headers** — Examine raw headers for cookie attributes. Note that attributes are case-insensitive but conventionally capitalized.
- **Scanner** — Burp's passive scanner automatically flags missing Secure, HttpOnly, and SameSite attributes.
- **Match and Replace** — Use Burp's match-and-replace rules to modify cookie values on the fly for manipulation testing.
- **Comparer** — Compare cookie values from different sessions or user accounts to identify shared or predictable components.

### Cookie Scope Exploitation Scenarios

Understanding how cookie scope issues chain into real attacks helps prioritize findings:

**Scenario 1: Subdomain session hijacking**
1. Target application at `app.example.com` sets session cookie with `Domain=.example.com`.
2. Attacker finds XSS on `blog.example.com` (a less-secured WordPress instance).
3. XSS payload on the blog reads the session cookie (if HttpOnly is also missing) or uses it to make authenticated requests to `app.example.com`.

**Scenario 2: Cookie tossing attack**
1. Attacker controls a subdomain (e.g., through subdomain takeover of `old.example.com`).
2. Attacker sets a cookie for `.example.com` from the controlled subdomain.
3. This cookie overrides or conflicts with the legitimate session cookie on `app.example.com`, enabling session fixation.

**Scenario 3: SameSite bypass via subdomain**
1. Application uses `SameSite=Lax` on session cookies.
2. Attacker finds an open redirect or XSS on a same-site subdomain.
3. Because the subdomain is same-site, the browser sends the cookie with the cross-origin request, bypassing the SameSite protection.

### Testing Methodology Summary

A structured approach to cookie security testing:

1. **Enumerate all cookies** — Browse the full application and record every cookie set via `Set-Cookie` headers. Use Burp HTTP history filtered by response header.
2. **Attribute audit** — For each cookie, check all attributes against the checklist below.
3. **Classification** — Categorize cookies by purpose (session, CSRF, tracking, preference) to determine which attributes are security-critical.
4. **Value analysis** — Decode cookie values (base64, URL encoding, hex) to identify embedded data.
5. **Manipulation testing** — Modify cookie values and observe application behavior for privilege escalation or logic bypass opportunities.
6. **Cross-browser verification** — Test SameSite behavior across browsers, as legacy browsers may not enforce the attribute.

## Detection & Mitigation Awareness

Cookie attribute testing is entirely passive. The tester inspects headers that are already part of normal HTTP responses. Cookie manipulation involves modifying request headers, which is indistinguishable from normal browser behavior from the server's perspective.

**Detection opportunities for defenders:**
- Monitor for session cookies being used from IP addresses or user agents that differ from the original session establishment (may indicate cookie theft).
- Log and alert on cookie values that have been tampered with (invalid format, unexpected length, decryption failure).
- Track instances where old session IDs are reused after invalidation (may indicate session fixation attempts).

**Mitigation checklist for reports:**

```
Session cookies should include:
[  ] Secure flag
[  ] HttpOnly flag
[  ] SameSite=Lax or Strict
[  ] No Domain attribute (or minimally scoped)
[  ] Path=/ (or appropriate scope)
[  ] No Expires/Max-Age (session lifetime only)
[  ] Server-side session timeout enforcement
[  ] __Host- prefix where supported
[  ] Cookie value encrypted or signed (tamper-resistant)
[  ] Session bound to client fingerprint (IP, user agent) where appropriate
```

## Cross-References

- [Session Management](../04-authentication-attacks/session-management.md) — Session lifecycle and fixation testing
- [CSRF](../07-client-side-attacks/csrf.md) — SameSite attribute impact on CSRF attacks

## References

- OWASP WSTG: Testing for Cookie Attributes (WSTG-SESS-01)
- OWASP Session Management Cheat Sheet
- RFC 6265bis: Cookies — HTTP State Management Mechanism (draft, SameSite)
- MDN Web Docs: Set-Cookie — https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie
- Chromium SameSite Updates: https://www.chromium.org/updates/same-site/
- CWE-614: Sensitive Cookie in HTTPS Session Without 'Secure' Attribute
