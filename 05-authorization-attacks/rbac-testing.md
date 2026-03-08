# RBAC Testing

> **OWASP Mapping:** WSTG-ATHZ-01 — Testing for Role-Based Access Control
> **OWASP Top 10:** A01:2021 — Broken Access Control
> **CWE:** CWE-862 — Missing Authorization
> **Detection Risk:** Low
> **Impact Risk:** High

---

## Strategic Overview

Role-Based Access Control (RBAC) testing is the systematic process of verifying that every application endpoint enforces the correct authorization for each defined role. Unlike ad-hoc IDOR or privilege escalation testing, RBAC testing aims for comprehensive coverage: every endpoint tested against every role, with clear pass/fail criteria.

RBAC testing is methodical and exhaustive. It requires building a complete map of the application's roles and endpoints, then systematically testing each combination. The goal is to identify every authorization gap before an attacker does — not just the obvious ones, but subtle edge cases like role transition states, recently revoked permissions, and indirect access paths.

Detection risk is Low because RBAC testing uses valid authentication tokens and makes well-formed requests to legitimate endpoints. The only anomaly is that a low-privilege user is requesting high-privilege endpoints, which most applications do not log or alert on.

---

## Technical Deep-Dive

### RBAC Testing Methodology Overview

The RBAC testing process follows five phases:

1. **Role Enumeration:** Identify all roles in the application
2. **Endpoint Mapping:** Catalog every endpoint and its intended role requirement
3. **Matrix Construction:** Build a role-endpoint matrix with expected access levels
4. **Systematic Testing:** Test every cell in the matrix
5. **Result Analysis:** Document and report gaps

### Identifying All Roles in the Application

**Discovery methods:**

Application documentation:
- Check user guides, admin manuals, API documentation
- Review onboarding flows that describe role types
- Examine subscription/pricing pages for feature differentiation

Registration and invitation flows:
```
POST /api/register
# What role options are available?
# Does the response reveal role information?

POST /api/invite
# What roles can be assigned during invitation?
```

API exploration:
```
GET /api/roles                    # Role listing endpoint
GET /api/users/me                 # Current user's role in response
GET /api/permissions              # Permission listing
GET /api/admin/roles              # Admin role management
```

Frontend source code:
```javascript
// Role constants in JavaScript bundles
const ROLES = {
  SUPER_ADMIN: 'super_admin',
  ADMIN: 'admin',
  MANAGER: 'manager',
  EDITOR: 'editor',
  VIEWER: 'viewer',
  GUEST: 'guest'
};

// Route guards revealing role requirements
{ path: '/billing', roles: ['admin', 'billing_admin'] }
{ path: '/reports', roles: ['admin', 'manager', 'analyst'] }
```

Database or configuration files (if accessible):
```
# Common role tables
roles: id, name, description, permissions
user_roles: user_id, role_id
```

**Common role hierarchies:**
```
Super Admin → Full system access, multi-tenant management
Admin       → Full access within a tenant/organization
Manager     → Team management, reporting, user management within scope
Editor      → Content creation and modification
Viewer      → Read-only access
Guest       → Limited public access
API User    → Programmatic access with specific scopes
```

### Building a Role-Endpoint Matrix

The role-endpoint matrix is the central artifact of RBAC testing. It maps every endpoint to every role with the expected authorization outcome.

**Step 1: Catalog all endpoints.**
Use Burp Suite's site map after comprehensive crawling. Export the endpoint list and deduplicate.

**Step 2: Determine intended access for each endpoint.**
Review documentation, frontend route guards, and test with the highest-privilege account to confirm all endpoints.

**Step 3: Construct the matrix.**

| Endpoint | Method | Super Admin | Admin | Manager | Editor | Viewer | Unauth |
|---|---|---|---|---|---|---|---|
| /api/users | GET | Allow | Allow | Allow | Deny | Deny | Deny |
| /api/users | POST | Allow | Allow | Deny | Deny | Deny | Deny |
| /api/users/{id} | DELETE | Allow | Allow | Deny | Deny | Deny | Deny |
| /api/reports | GET | Allow | Allow | Allow | Deny | Allow | Deny |
| /api/reports | POST | Allow | Allow | Allow | Deny | Deny | Deny |
| /api/settings | GET | Allow | Allow | Deny | Deny | Deny | Deny |
| /api/settings | PUT | Allow | Deny | Deny | Deny | Deny | Deny |
| /api/content | GET | Allow | Allow | Allow | Allow | Allow | Deny |
| /api/content | POST | Allow | Allow | Allow | Allow | Deny | Deny |
| /api/billing | GET | Allow | Allow | Deny | Deny | Deny | Deny |
| /api/billing | PUT | Allow | Deny | Deny | Deny | Deny | Deny |

**Step 4: Fill in actual results during testing.**
Mark each cell as: PASS (access matches expectation), FAIL (unauthorized access granted), or FAIL (authorized access denied — false positive but still a finding).

### Systematic Testing: Every Endpoint x Every Role

**Account preparation:**
1. Create one account for each role
2. Obtain session tokens/cookies for each account
3. Store tokens securely for the duration of testing

```
super_admin_token = "Bearer eyJ...super_admin"
admin_token       = "Bearer eyJ...admin"
manager_token     = "Bearer eyJ...manager"
editor_token      = "Bearer eyJ...editor"
viewer_token      = "Bearer eyJ...viewer"
```

**Manual testing with Burp Repeater:**
1. Capture a request as the highest-privilege user
2. Send to Repeater
3. Create multiple Repeater tabs, one per role
4. In each tab, replace the Authorization header with the corresponding role's token
5. Send all and compare responses

**Scripted testing:**
```python
import requests

BASE = "https://target.com"
TOKENS = {
    "super_admin": "Bearer eyJ...sa",
    "admin": "Bearer eyJ...admin",
    "manager": "Bearer eyJ...mgr",
    "editor": "Bearer eyJ...edit",
    "viewer": "Bearer eyJ...view",
    "unauth": None,
}

ENDPOINTS = [
    ("GET", "/api/users"),
    ("POST", "/api/users"),
    ("DELETE", "/api/users/test-id"),
    ("GET", "/api/reports"),
    ("POST", "/api/reports"),
    ("GET", "/api/settings"),
    ("PUT", "/api/settings"),
    ("GET", "/api/billing"),
]

EXPECTED = {
    # (method, path, role): expected_allowed (True/False)
    ("GET", "/api/users", "viewer"): False,
    ("POST", "/api/users", "manager"): False,
    ("DELETE", "/api/users/test-id", "editor"): False,
    ("PUT", "/api/settings", "admin"): False,
    # ... complete matrix
}

for method, path in ENDPOINTS:
    for role, token in TOKENS.items():
        headers = {"Authorization": token} if token else {}
        resp = requests.request(method, f"{BASE}{path}", headers=headers)
        allowed = resp.status_code in (200, 201, 204)
        expected = EXPECTED.get((method, path, role), False)
        status = "PASS" if allowed == expected else "FAIL"
        if status == "FAIL":
            print(f"[FAIL] {role:15s} {method:6s} {path:30s} "
                  f"Expected={'Allow' if expected else 'Deny':5s} "
                  f"Got={resp.status_code}")
```

### Burp Autorize Complete Workflow

Autorize is the primary Burp extension for automated RBAC testing.

**Installation:**
1. Burp Suite → Extender → BApp Store → Install "Autorize"
2. Autorize tab appears in the main interface

**Setup with low-privilege session cookie:**
1. Log in as the lowest-privilege role (e.g., Viewer) in a separate browser
2. Extract the session cookie or Authorization header
3. In Autorize → Configuration:
   - Paste the low-privilege token in the "Headers to replace" section
   - Example: `Authorization: Bearer eyJ...viewer_token`
   - Or: `Cookie: session=viewer_session_value`

**Configuring filters and scope:**
1. Interception Filters → Add the target domain
2. Optionally filter to specific paths (e.g., `/api/`)
3. Exclude paths that are irrelevant:
   - Static assets (`*.js`, `*.css`, `*.png`)
   - Logout endpoint (would invalidate the session)
   - CSRF token endpoints (may cause false positives)
   - Health check and ping endpoints

**Running the test:**
1. Click "Autorize is turned off" to enable
2. Browse the application as the high-privilege user (Admin or Super Admin)
3. Perform every action: view pages, create resources, edit settings, delete items, manage users
4. Autorize automatically replays each request with the low-privilege cookie

**Interpreting results:**

| Color | Meaning | Action |
|---|---|---|
| Red (Bypassed) | Low-privilege request received the same response as high-privilege | Confirmed authorization failure — document and report |
| Green (Enforced) | Low-privilege request received 401/403 | Authorization working correctly |
| Yellow (NA/Inconclusive) | Response differs but is not a clear 401/403 | Manual review needed — check response body |

**Tips for accurate results:**
- Compare response bodies, not just status codes. Some applications return 200 with an error message.
- Use Autorize's "Enforcement Detector" feature: add patterns that indicate access denial (e.g., "Access Denied", "Unauthorized", "Forbidden").
- Add patterns that indicate success (e.g., user-specific data fields) to the "Detection" configuration.

**Handling complex authentication (JWT, custom headers):**

For JWT-based applications:
```
# In Autorize's header replacement, specify the full Authorization header
Authorization: Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...viewer_jwt
```

For applications with multiple auth components:
```
# Add all required headers
Authorization: Bearer eyJ...viewer
X-CSRF-Token: viewer_csrf_token
X-Tenant-Id: viewer_tenant
```

For applications requiring cookie AND header auth:
```
Cookie: session=viewer_session; csrf=viewer_csrf
X-Custom-Auth: viewer_custom_value
```

### AuthMatrix Extension for Multi-Role Testing

AuthMatrix extends Autorize's concept to test multiple roles simultaneously.

**Setup:**
1. Install AuthMatrix from BApp Store
2. Define roles in the configuration panel
3. For each role, provide the session credentials
4. Mark each endpoint-role combination with expected access (Allow/Deny)
5. Run the test — AuthMatrix replays requests for all roles

**Advantages over Autorize:**
- Tests all roles in a single pass (Autorize only compares two at a time)
- Allows pre-defining expected outcomes for automated pass/fail evaluation
- Generates a comprehensive report matrix

**Configuration:**
1. Add roles: Super Admin, Admin, Manager, Editor, Viewer, Unauthenticated
2. For each role, add the cookie/header
3. Send requests from Burp's site map to AuthMatrix
4. For each request, check/uncheck which roles should have access
5. Run — AuthMatrix tests every combination and highlights failures

### API Authorization Testing Across Roles

**GraphQL role testing:**
```graphql
# Test admin-only queries with each role's token
query { allUsers { id email role } }
query { systemConfig { databaseUrl secretKey } }
mutation { deleteUser(id: "123") { success } }
mutation { updateRole(userId: "123", role: ADMIN) { success } }
```

**REST API role testing — special cases:**
```
# Bulk operations (often less protected than individual operations)
POST /api/users/bulk-delete
POST /api/data/export-all

# Admin-only query parameters on regular endpoints
GET /api/orders?include_all_users=true
GET /api/data?admin_view=1

# Hidden API versions
GET /api/v2/admin/users  (v2 may have different auth than v1)
GET /api/internal/metrics
```

### Testing Role Transition and Role Removal

**Role downgrade testing:**
1. Start as Admin, generate a session token
2. Downgrade the account to Viewer (via another admin account)
3. Use the original Admin session token
4. Test: does the application still honor the old Admin-level token?

**Role removal testing:**
1. Assign a user the Manager role
2. Generate a session token
3. Remove the Manager role from the user
4. Use the old session token
5. Test: can the user still access Manager endpoints?

**Session invalidation on role change:**
Many applications fail to invalidate existing sessions when roles change. A user who was an admin 5 minutes ago may retain admin access through their existing session indefinitely.

### Negative Testing

Negative testing ensures that denied access remains denied under various conditions.

**Conditions to test:**
- Direct URL access to denied endpoints
- Modifying the HTTP method (GET → POST, PUT → PATCH)
- Adding admin parameters to allowed endpoints
- Parameter pollution (adding duplicate role parameters)
- Case variation in URLs (/Admin vs /admin vs /ADMIN)
- Path traversal in URLs (/api/users/../admin/users)
- HTTP verb tunneling (POST with X-HTTP-Method-Override: DELETE)
- Content-Type manipulation (same request as JSON vs. form-encoded)

### Practical Template for Tracking RBAC Test Results

**Spreadsheet/CSV format for tracking:**

```
Endpoint,Method,Feature,Super Admin (Expected),Super Admin (Actual),Admin (Expected),Admin (Actual),Manager (Expected),Manager (Actual),Editor (Expected),Editor (Actual),Viewer (Expected),Viewer (Actual),Unauth (Expected),Unauth (Actual),Status,Notes
/api/users,GET,List users,Allow,Allow,Allow,Allow,Allow,Allow,Deny,Deny,Deny,Deny,Deny,Deny,PASS,
/api/users,POST,Create user,Allow,Allow,Allow,Allow,Deny,Allow,Deny,Deny,Deny,Deny,Deny,Deny,FAIL,Manager can create users
/api/users/{id},DELETE,Delete user,Allow,Allow,Allow,Allow,Deny,Deny,Deny,Deny,Deny,Deny,Deny,Deny,PASS,
/api/settings,PUT,Update settings,Allow,Allow,Deny,Allow,Deny,Deny,Deny,Deny,Deny,Deny,Deny,Deny,FAIL,Admin can update settings (Super Admin only)
```

**Key tracking fields:**
- Endpoint and HTTP method
- Feature description (human-readable)
- Expected and actual result for each role
- Overall pass/fail status
- Notes for findings, edge cases, or follow-up items

**Summary metrics:**
- Total endpoint-role combinations tested
- Number of authorization failures found
- Percentage of endpoints with at least one failure
- Breakdown by failure type (vertical escalation, horizontal access, missing auth)

---

## Detection & Mitigation Awareness

### What Defenders Implement

- **Centralized authorization middleware:** A single authorization layer that all requests pass through, reducing the risk of inconsistent enforcement.
- **Policy-as-code frameworks:** Tools like OPA (Open Policy Agent), Casbin, or custom ABAC/RBAC engines that define authorization rules declaratively.
- **Automated authorization testing in CI/CD:** Integration tests that verify the role-endpoint matrix on every deployment.
- **Session invalidation on role change:** Immediately invalidating all sessions when a user's role is modified.
- **Audit logging:** Recording all authorization decisions (both allow and deny) for monitoring and forensics.

### Testing Considerations

- RBAC testing is time-intensive. Prioritize high-impact endpoints (financial, PII, admin functions) if full coverage is not feasible.
- Automate where possible using Autorize, AuthMatrix, or custom scripts.
- Test during each release cycle — new endpoints may not inherit authorization controls from existing ones.
- Document the complete role-endpoint matrix as a deliverable. It serves as both a test record and a reference for developers.
- Test with real accounts at every role level. Do not rely on role simulation or assumed behavior.

---

## Cross-References

- [Privilege Escalation](privilege-escalation.md) — Vertical escalation techniques that RBAC testing aims to detect
- [Horizontal Access Control](horizontal-access-control.md) — Same-privilege access control testing
- [IDOR](idor.md) — Object-level authorization failures
- [Mass Assignment](../10-business-logic/mass-assignment.md) — Parameter injection that may bypass RBAC

---

## References

- OWASP WSTG — Testing for Role-Based Access Control (WSTG-ATHZ-01)
- OWASP Top 10 2021 — A01: Broken Access Control
- CWE-862: Missing Authorization
- Autorize Burp Extension — https://github.com/PortSwigger/autorize
- AuthMatrix Burp Extension — https://github.com/SecurityInnovation/AuthMatrix
- OWASP API Security Top 10 — API5: Broken Function Level Authorization
- NIST RBAC Model — https://csrc.nist.gov/projects/role-based-access-control
