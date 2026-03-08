# Privilege Escalation

> **OWASP Mapping:** WSTG-ATHZ-02 — Testing for Privilege Escalation
> **OWASP Top 10:** A01:2021 — Broken Access Control
> **CWE:** CWE-285 — Improper Authorization
> **Detection Risk:** Low
> **Impact Risk:** Critical

---

## Strategic Overview

Privilege escalation in web applications occurs when a user gains access to functionality or data beyond their authorized permission level. Vertical privilege escalation — elevating from a regular user to an administrator — is the most impactful variant, potentially granting full control over the application, its data, and its users.

This vulnerability class persists because authorization logic is often implemented inconsistently. Developers may protect the admin UI but leave the underlying API endpoints unprotected. They may check roles on the frontend but skip server-side validation. They may enforce authorization on GET requests but forget PUT and DELETE. Every inconsistency is an escalation opportunity.

Detection risk is rated Low because privilege escalation testing typically involves normal-looking HTTP requests that blend with legitimate traffic. The requests hit real endpoints with valid authentication — only the authorization context is wrong.

---

## Technical Deep-Dive

### Vertical Privilege Escalation — User to Admin

The fundamental test: can a regular user access admin-only functionality by directly requesting admin endpoints?

**Direct URL Access:**
```
# Admin panel URLs to test as a regular user
GET /admin
GET /admin/dashboard
GET /administrator
GET /manage
GET /internal/users
GET /api/admin/users
GET /api/v1/admin/settings
GET /console
GET /debug
GET /_admin
```

A surprising number of applications only hide admin links from the UI but do not enforce access control on the endpoints themselves.

**Testing methodology:**
1. Authenticate as an admin user and map all admin-accessible endpoints using Burp's site map
2. Log out and authenticate as a regular user
3. Replay every admin endpoint with the regular user's session
4. Document which endpoints return data vs. 403/401

### Role Parameter Manipulation

Applications sometimes include role information in request parameters, trusting client-supplied values.

**Registration endpoint:**
```json
POST /api/register
Content-Type: application/json

{
  "username": "newuser",
  "email": "new@example.com",
  "password": "P@ssw0rd!",
  "role": "user"
}
```

Change `"role": "user"` to `"role": "admin"`, `"role": "administrator"`, or `"role": 1` (if roles are numeric). Also try:
- `"isAdmin": true`
- `"privileges": "all"`
- `"group": "administrators"`
- `"access_level": 9`
- `"user_type": "staff"`

**Profile update endpoint:**
```json
PUT /api/users/me
Content-Type: application/json

{
  "name": "Test User",
  "role": "admin"
}
```

Even if the application does not display a role field in the UI form, the API may accept and process it.

### Hidden Admin Endpoint Discovery

**Common patterns to test:**
```
/api/v1/admin/users          (admin namespace in API)
/api/internal/config          (internal namespace)
/graphql?query={adminPanel}   (GraphQL admin queries)
/swagger-ui/                  (API documentation exposing admin endpoints)
/api-docs                     (OpenAPI spec revealing hidden routes)
/.well-known/                 (configuration endpoints)
/actuator                     (Spring Boot management)
/health                       (health check with config data)
/metrics                      (application metrics)
/env                          (environment variables)
```

**JavaScript source analysis:**
```javascript
// Often found in bundled frontend code
const routes = [
  { path: '/dashboard', role: 'user' },
  { path: '/admin/users', role: 'admin' },       // Hidden admin route
  { path: '/admin/settings', role: 'superadmin' }, // Hidden superadmin route
  { path: '/internal/logs', role: 'admin' },
];
```

Search JavaScript files for path definitions, API endpoint constants, and role checks. These reveal endpoints the UI hides but the server may still serve.

### API Privilege Escalation

**HTTP Method Manipulation:**
An endpoint may enforce authorization for one HTTP method but not others.

```
GET  /api/admin/users → 403 Forbidden (blocked)
POST /api/admin/users → 200 OK (user created as admin)
```

Test all methods: GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD.

**Adding Admin Parameters:**
Inject admin-related parameters into normal API requests:

```json
POST /api/settings/update
{
  "theme": "dark",
  "admin": true,
  "role": "admin",
  "is_superuser": 1
}
```

The application may process unexpected parameters through mass assignment, inadvertently elevating privileges.

**Header-Based Escalation:**
Some applications trust specific headers for internal routing:
```
GET /api/users
X-Original-URL: /api/admin/users
X-Forwarded-For: 127.0.0.1
X-Custom-Role: admin
```

Reverse proxies or application frameworks may use `X-Original-URL` or `X-Rewrite-URL` to override the request path, bypassing URL-based access controls.

### Privilege Escalation via Registration

**Self-registration with elevated role:**
1. Register a normal account and capture the registration request
2. Identify role-related fields (even if not shown in the form)
3. Add role parameters to the registration request
4. Verify the new account's privilege level

**Invitation-based escalation:**
```json
POST /api/invitations
{
  "email": "attacker@evil.com",
  "role": "admin",
  "team_id": "target-team"
}
```

If the invitation endpoint does not validate the inviter's permission to assign roles, attackers can self-invite as admins.

### Response Manipulation — Client-Side Role Checks

Some applications perform authorization checks in the frontend, returning all data but conditionally rendering UI elements based on the user's role.

**Identifying client-side checks:**
```json
// API response for regular user
{
  "user": {
    "name": "Test User",
    "role": "user",
    "features": ["view_dashboard"]
  }
}
```

If the frontend hides admin buttons based on the `role` field, intercepting and modifying the response reveals admin functionality:

```json
// Modified response via Burp Proxy
{
  "user": {
    "name": "Test User",
    "role": "admin",
    "features": ["view_dashboard", "manage_users", "system_settings"]
  }
}
```

**Burp Match-and-Replace for response modification:**
1. Proxy → Options → Match and Replace
2. Add rule: Response body — Match `"role":"user"` → Replace `"role":"admin"`
3. Browse the application normally — admin UI elements appear
4. Test whether the admin actions actually work (if the server also trusts the role, it is a true vulnerability; if the server rejects the action, it is a UI-only issue — still worth reporting as an information disclosure)

### Multi-Tenant Privilege Escalation

In SaaS applications, escalation can cross tenant boundaries.

**Tenant context manipulation:**
```
GET /api/settings
X-Tenant-Id: victim-tenant
Authorization: Bearer attacker_token
```

**Org switching without re-auth:**
```
POST /api/switch-org
{
  "org_id": "victim-org-uuid"
}
```

**Testing approach:**
1. Create accounts in two separate tenants
2. Using Tenant A's session, attempt to access Tenant B's admin endpoints
3. Try modifying tenant identifiers in headers, cookies, and request bodies
4. Check if admin privileges in Tenant A grant any access in Tenant B

### Burp Autorize for Privilege Escalation Testing

Autorize is the most efficient tool for systematic privilege escalation testing.

**Setup for vertical escalation:**
1. Configure two browser sessions: admin (primary) and regular user (replacement)
2. In Autorize, set the regular user's session cookie as the replacement header
3. Browse the entire admin interface as the admin user
4. Autorize replays every request with the regular user's session
5. Red entries indicate the regular user can access admin functionality

**Interpreting results:**
- Focus on admin-only endpoints that return 200 with the regular user's session
- Check response bodies — a 200 response with an error message in the body is not a true bypass
- Pay attention to POST/PUT/DELETE actions, not just data reads
- Document the exact request and response for each finding

**Repeater for targeted role testing:**
1. Capture an admin action in Burp Proxy
2. Send to Repeater
3. Replace the admin session token with a regular user's token
4. Submit and compare responses
5. Systematically test each admin endpoint

### Privilege Escalation via JWT Manipulation

If the application uses JWTs with role claims:

```json
// Decoded JWT payload
{
  "sub": "user123",
  "role": "user",
  "exp": 1709856000
}
```

**Attacks to attempt:**
- Change `"role": "user"` to `"role": "admin"` and re-sign with `alg: none`
- Change the algorithm from RS256 to HS256 and sign with the public key
- Brute-force weak HMAC secrets with tools like jwt_tool
- Remove the signature entirely if the server does not validate it

```bash
# jwt_tool for automated JWT privilege escalation testing
python3 jwt_tool.py <token> -T -S hs256 -p '' -I -pc role -pv admin
```

---

## Detection & Mitigation Awareness

### What Defenders Implement

- **Server-side role validation on every request:** Middleware or decorators that check the authenticated user's role against endpoint requirements.
- **Deny-by-default access control:** All endpoints require explicit permission grants rather than only blocking known admin paths.
- **Centralized authorization framework:** A single authorization layer (e.g., OPA, Casbin) rather than ad-hoc checks scattered through the codebase.
- **Audit logging of privilege-sensitive actions:** Admin actions are logged with user identity, enabling detection of escalation.
- **Rate limiting on admin endpoints:** Slows automated testing.

### Testing Considerations

- Privilege escalation testing generates legitimate-looking traffic, making it low-risk for detection.
- Always test with real accounts at different privilege levels — do not assume based on HTTP status codes alone.
- Document the exact escalation path: which role, which endpoint, what action was possible.
- Test both read (data access) and write (data modification) escalation separately.

---

## Cross-References

- [IDOR](idor.md) — Object-level access control failures that enable escalation
- [RBAC Testing](rbac-testing.md) — Systematic role-based testing methodology
- [Mass Assignment](../10-business-logic/mass-assignment.md) — Parameter injection leading to privilege escalation
- [Horizontal Access Control](horizontal-access-control.md) — Same-privilege-level access control testing

---

## References

- OWASP WSTG — Testing for Privilege Escalation (WSTG-ATHZ-02)
- OWASP Top 10 2021 — A01: Broken Access Control
- CWE-285: Improper Authorization
- PortSwigger Web Security Academy — Access Control Vulnerabilities
- OWASP API Security Top 10 — API5: Broken Function Level Authorization
- jwt_tool — https://github.com/ticarpi/jwt_tool
