# SSO Attacks

> **OWASP Mapping:** WSTG-ATHN-01 — Testing for Credentials Transported over an Encrypted Channel
> **OWASP Top 10:** A07:2021 — Identification and Authentication Failures
> **CWE:** CWE-287
> **Detection Risk:** Low
> **Impact Risk:** Critical

---

## Strategic Overview

Single Sign-On (SSO) consolidates authentication into a centralized trust model where one identity provider grants access to multiple applications. While this reduces password fatigue and centralizes security controls, it also creates a single point of compromise -- an SSO vulnerability or token theft grants access to every connected application simultaneously. The blast radius of an SSO attack is proportional to the number of relying applications.

From a penetration testing perspective, SSO introduces unique attack vectors beyond individual protocol weaknesses (covered in OAuth, SAML, and JWT files). The systemic issues -- trust boundary confusion, inconsistent enforcement, cross-application token reuse, and logout propagation failures -- represent the SSO-specific attack surface. Detection risk is low because SSO tokens and redirects are structurally indistinguishable from legitimate operations.

---

## Technical Deep-Dive

### SSO Architecture Overview

**Centralized SSO:**

A single authentication service manages all sessions. Common implementations:
- Enterprise: AD FS, Azure AD/Entra ID, Okta, Ping Identity
- Consumer: Google Sign-In, Sign In with Apple, Facebook Login
- Custom: In-house authentication gateway

```
User -> SSO Portal -> Authentication -> Token issued -> Redirect to App A
                                                     -> Redirect to App B
                                                     -> Redirect to App C
```

**Federated SSO:**

Multiple independent identity providers with trust relationships:
- Cross-organization B2B access
- Multi-tenant SaaS platforms
- Government identity federation

```
User -> Organization A IdP -> Trust -> Organization B SP
User -> Organization C IdP -> Trust -> Organization B SP
```

**Attack implications:** Centralized SSO means compromising the IdP compromises everything. Federated SSO means trust relationships between organizations create lateral movement paths.

### Token Reuse Across Applications and Tenants

SSO tokens are designed to be accepted by multiple applications. Testing whether tokens have appropriate scope restrictions:

**Cross-Application Token Reuse:**

```
1. Authenticate to Application A via SSO
2. Capture the SSO token (cookie, JWT, SAML assertion)
3. Present the same token directly to Application B's authentication endpoint
4. If Application B accepts the token without requiring a new SSO round-trip,
   cross-application token reuse is possible
```

**Testing Scope:**
- Check if the token's audience (`aud`) claim is validated per-application
- Test if a token issued for App A is accepted by App B's API endpoints
- Verify if refresh tokens from one application work at another application's token endpoint

**Cross-Tenant Token Reuse:**

In multi-tenant environments:

```
1. Authenticate as user in Tenant A
2. Modify the tenant identifier in the token or request:
   - tenant_id claim in JWT
   - Issuer URL in SAML assertion
   - Organization header in API request
3. Attempt to access Tenant B's resources
4. If access is granted, tenant isolation is broken
```

**Practical Example:**

```http
# Token from Tenant A
GET /api/data HTTP/1.1
Authorization: Bearer eyJ...tenant_a_token...
X-Tenant-ID: tenant_b    # Changed from tenant_a

# If the application trusts X-Tenant-ID without validating
# it against the token's claims, cross-tenant access is possible
```

### SSO Bypass via Direct Application Access

Applications that support SSO should not allow authentication bypass by accessing them directly without going through the SSO flow.

**Testing Direct Access:**

```
1. Identify all authentication endpoints:
   - SSO login: /auth/sso/callback
   - Local login: /auth/login (may still exist)
   - API authentication: /api/auth/token
   - Legacy endpoints: /login.php, /j_security_check

2. Attempt local authentication if the endpoint exists:
   POST /auth/login
   username=admin&password=admin

3. Check for authentication API endpoints that bypass SSO:
   POST /api/auth/token
   {"client_id": "mobile_app", "username": "admin", "password": "admin"}

4. Test if service accounts or API keys bypass SSO entirely
```

**Registration Bypass:**

```
1. If the application has a registration endpoint, create a local account
2. Check if local accounts bypass SSO and MFA requirements
3. Test if the email domain is validated during registration
   (e.g., can you register admin@target.com locally?)
```

**Debug/Development Endpoints:**

```
GET /auth/debug
GET /auth/backdoor
GET /auth/test-login?user=admin
GET /impersonate?user=admin
```

These endpoints sometimes persist from development into production, providing SSO bypass.

### Session Management Across SSO Boundaries

SSO creates multiple concurrent sessions: the IdP session and individual SP (application) sessions. Testing the relationship between these:

**IdP Session Independence:**

```
1. Authenticate via SSO (establishes IdP session + App A session)
2. Navigate to App B (SSO grants access using existing IdP session)
3. Terminate the App A session (logout from App A only)
4. Check: Is the IdP session still valid?
5. Check: Can you access App B without re-authenticating?
6. Check: Can you access App A again via SSO without re-authenticating?
```

**Session Duration Mismatch:**

```
IdP session timeout:    8 hours
App A session timeout:  30 minutes
App B session timeout:  24 hours

Attack: After App A session expires, initiate SSO flow.
If IdP session is still valid, a new App A session is created
without re-authentication, effectively bypassing App A's
shorter timeout policy.
```

**Token Refresh Behavior:**

```
1. Authenticate via SSO
2. Wait for the application's access token to expire
3. Observe the refresh behavior:
   - Silent refresh via IdP iframe (SSO session must be valid)
   - Refresh token exchange (does not require IdP session)
   - Automatic re-authentication redirect

4. If refresh tokens work independently of the IdP session,
   revoking access at the IdP does not immediately revoke
   application access
```

### Account Linking Abuse

Many applications allow linking multiple authentication methods (SSO + local account, multiple SSO providers):

**Account Takeover via Linking:**

```
1. Attacker creates a local account on the application
2. Attacker initiates SSO linking with their own IdP account
3. Attacker captures the OAuth/SAML callback URL before it completes
4. Attacker delivers this callback URL to the victim (CSRF)
5. Victim's existing account gets linked to attacker's SSO identity
6. Attacker logs in via SSO and accesses victim's account
```

**Prerequisite:** Missing or weak CSRF protection on the account linking endpoint.

**Testing:**

```
1. Initiate account linking in a test account
2. Capture the callback URL (contains authorization code or SAML assertion)
3. Test if this URL works in a different user's session
4. Check for state/nonce validation on the linking callback
5. Verify if email verification is required before linking completes
```

**Duplicate Account Exploitation:**

```
1. Register local account as user@target.com
2. Later, SSO is enabled with same email
3. Are the accounts merged automatically?
4. Can both authentication methods access the same data?
5. If separate accounts exist with the same email, test privilege confusion
```

### IdP Confusion Attacks

In federated environments supporting multiple IdPs:

**IdP Substitution:**

```
1. Application trusts IdP-A (corporate) and IdP-B (partner)
2. Authenticate via IdP-B (partner identity)
3. Check if the application distinguishes between IdP sources
4. Test if a user authenticated via IdP-B can access resources
   restricted to IdP-A users
```

**Issuer Validation Bypass:**

```http
# Legitimate token from trusted IdP
{"iss": "https://idp.trusted.com", "sub": "user123"}

# Token from attacker IdP with similar issuer
{"iss": "https://idp.trusted.com.attacker.com", "sub": "admin"}
{"iss": "https://idp.trusted.com/", "sub": "admin"}  # Trailing slash
{"iss": "https://IDP.TRUSTED.COM", "sub": "admin"}    # Case variation
```

**Testing:**
- Register a test IdP with an issuer URL similar to the trusted one
- Submit tokens signed by the test IdP
- Check if the application performs exact string matching on the issuer

### Forced Authentication Bypass

SSO often supports a "forced authentication" parameter that requires re-authentication even with an active IdP session (used for sensitive operations):

```http
# SAML AuthnRequest with ForceAuthn
<samlp:AuthnRequest ForceAuthn="true" ...>

# OIDC with prompt=login
GET /authorize?prompt=login&...
```

**Testing:**

```
1. Identify operations that trigger forced re-authentication
   (e.g., accessing admin panel, changing security settings)
2. Intercept the authentication request
3. Remove or modify the forced authentication parameter:
   - ForceAuthn="true" -> ForceAuthn="false" (SAML)
   - prompt=login -> prompt=none (OIDC)
   - Remove the parameter entirely
4. If the IdP does not enforce forced authentication, the
   security control is bypassed
```

### SSO Logout Propagation Testing

Single Logout (SLO) should terminate sessions across all applications when a user logs out from any one:

**Testing Logout Propagation:**

```
1. Authenticate via SSO to Applications A, B, and C
2. Capture session tokens for all three applications
3. Log out from Application A
4. Test session validity for Application B and C:
   - Send requests using captured tokens
   - If sessions remain valid, logout does not propagate

5. Log out from the IdP directly
6. Test if all application sessions are terminated
```

**Front-Channel vs Back-Channel Logout:**

- **Front-channel:** IdP sends logout notification via browser redirects (iframes). If the user closes the browser, notifications may not reach all SPs.
- **Back-channel:** IdP sends direct server-to-server logout requests. More reliable but requires SPs to implement a logout endpoint.

**Testing Back-Channel Logout:**

```
1. Identify the application's back-channel logout endpoint
   (usually in SAML metadata or OIDC configuration)
2. Send a logout request directly to this endpoint
3. Verify if the associated session is actually terminated
4. Test with invalid or malformed logout tokens
```

**Practical Impact of Failed Logout Propagation:**

```
Scenario: Employee leaves organization
1. HR disables account in IdP
2. IdP session is terminated
3. But: Active sessions in Apps A, B, C may persist
4. Former employee retains access until sessions expire naturally
5. Critical for applications with long session timeouts (24hr+)
```

---

## Detection & Mitigation Awareness

Defenders monitor for:
- SSO tokens used across applications they were not issued for
- Sessions persisting after IdP account disablement
- Direct authentication attempts bypassing SSO
- Account linking operations without user-initiated flow
- Logout events not followed by session termination across connected apps

**Well-implemented SSO security:**
- Validate token audience per-application
- Enforce SSO as the only authentication path (disable local login)
- Implement back-channel logout with confirmation
- Synchronize session timeouts across applications
- Monitor for concurrent sessions across geographic regions
- Require re-authentication for sensitive operations (not just SSO session check)

---

## Cross-References

- [OAuth/OIDC Attacks](oauth-oidc-attacks.md) -- OAuth-based SSO implementation attacks
- [SAML Attacks](saml-attacks.md) -- SAML-based SSO implementation attacks
- [JWT Attacks](jwt-attacks.md) -- JWT token attacks in SSO contexts
- [Session Management](session-management.md) -- Session lifecycle across SSO boundaries
- [MFA Bypass](mfa-bypass.md) -- MFA enforcement in SSO flows

---

## References

- OWASP Testing Guide: WSTG-ATHN-01
- OWASP Single Sign-On Security
- NIST SP 800-63C: Federation and Assertions
- OpenID Connect Front-Channel Logout 1.0
- OpenID Connect Back-Channel Logout 1.0
- SAML V2.0 Single Logout Protocol
- CWE-287: Improper Authentication
- PortSwigger: SSO Vulnerabilities and Misconfigurations
