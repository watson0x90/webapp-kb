# REST API Security Testing

> **OWASP Mapping:** WSTG-INPV-01 — Testing for Input Validation
> **OWASP Top 10:** A01:2021 — Broken Access Control
> **CWE:** CWE-285
> **Detection Risk:** Medium
> **Impact Risk:** High

---

## Strategic Overview

REST APIs form the backbone of modern web applications, mobile backends, and microservices architectures. Unlike traditional web applications where business logic is partially enforced through the UI, REST APIs expose raw functionality directly, making them prime targets for authorization bypass, data exposure, and abuse attacks. The OWASP API Security Top 10 highlights that broken object-level authorization (BOLA) remains the single most critical API vulnerability, affecting the majority of tested APIs.

API security testing requires a shift in methodology from traditional web testing. There is no UI to guide the tester — understanding the API surface, authentication mechanisms, authorization model, and data flow requires systematic enumeration and documentation before exploitation begins.

## Technical Deep-Dive

### Authentication Testing

APIs implement authentication through several mechanisms, each with distinct attack vectors.

**API Key Authentication:**
```
GET /api/v2/users HTTP/1.1
Host: api.target.com
X-API-Key: a1b2c3d4e5f6g7h8i9j0
```

Testing considerations:
- Check if the key is transmitted in headers, query parameters, or cookies
- Query parameter keys leak in logs, Referer headers, and browser history
- Test for key reuse across environments (dev keys working in production)
- Check if keys can be generated without rate limiting
- Verify key revocation actually works
- Look for keys in JavaScript source, mobile app binaries, and public repositories

**Bearer Token (OAuth/JWT):**
```
GET /api/users/me HTTP/1.1
Authorization: Bearer eyJhbGciOiJSUzI1NiIs...
```

- Test token expiration enforcement (use expired tokens)
- Test token scope — does a read-only token allow write operations?
- Check token rotation on privilege changes (password reset, role change)
- Verify token revocation (logout should invalidate the token server-side)
- See JWT-specific attacks in authentication section

**Basic Authentication:**
```
GET /api/admin/users HTTP/1.1
Authorization: Basic YWRtaW46cGFzc3dvcmQ=
```

- Base64-decoded, not encrypted — must use TLS
- Test for credential brute force (no lockout on API endpoints)
- Check if Basic auth is accepted alongside token auth (downgrade)

### Broken Object Level Authorization (BOLA)

BOLA (also known as IDOR in traditional web testing) occurs when the API does not verify that the requesting user has permission to access the specific object referenced by the identifier.

**Identification Pattern:**
```
GET /api/v2/orders/10452         <- Your order
GET /api/v2/orders/10453         <- Another user's order (BOLA if accessible)
```

**Testing methodology:**

1. Create two accounts with different privilege levels
2. Perform all API operations as User A, recording object IDs
3. Attempt to access User A's objects using User B's credentials
4. Test across all CRUD operations — read access may be blocked but delete may not

**Common BOLA patterns:**
```
# Sequential integer IDs (easiest to exploit)
GET /api/invoices/1001
GET /api/invoices/1002

# UUID-based (harder but not impossible — leak via other endpoints)
GET /api/documents/550e8400-e29b-41d4-a716-446655440000

# Composite keys
GET /api/tenants/acme/users/john

# Nested resources (parent object authorization checked, child not)
GET /api/projects/123/tasks/456    <- Check if task 456 belongs to project 123
```

**Burp Intruder for BOLA testing:**
- Use Sniper mode with sequential payload on the object ID
- Compare response sizes and status codes
- Filter for 200 responses that return different data than expected

### Broken Function Level Authorization (BFLA)

BFLA occurs when a regular user can invoke administrative or privileged API functions.

**Testing approach:**
```
# Normal user endpoint
GET /api/users/me

# Admin endpoint — test with normal user token
GET /api/admin/users
POST /api/admin/users/disable
DELETE /api/users/10453
PUT /api/users/10453/role
```

**Common BFLA patterns:**
- Predictable admin paths: `/api/admin/`, `/api/internal/`, `/api/management/`
- HTTP method-based authorization: GET allowed for all, but PUT/DELETE should be admin-only
- Role parameter manipulation: changing `role=user` to `role=admin` in requests
- API documentation reveals admin endpoints accessible to authenticated users

### Mass Assignment and Excessive Data Exposure

**Mass Assignment (API3:2023):**
```
# Normal profile update
PUT /api/users/me
{"name": "John", "email": "john@example.com"}

# Mass assignment attempt — add extra fields
PUT /api/users/me
{"name": "John", "email": "john@example.com", "role": "admin", "is_verified": true, "balance": 99999}
```

Finding exploitable fields:
- Read API responses — they often return more fields than accepted on input
- Check API documentation (Swagger/OpenAPI) for model definitions
- Examine JavaScript source for form models with commented-out fields
- Try common privilege fields: `role`, `is_admin`, `group`, `permissions`, `active`, `verified`, `balance`, `plan`

**Excessive Data Exposure (API3:2019):**
```
# API returns full user object including sensitive fields
GET /api/users/me
{
  "id": 1001,
  "name": "John",
  "email": "john@example.com",
  "ssn": "123-45-6789",          <- Sensitive
  "password_hash": "$2b$12...",   <- Critical
  "internal_notes": "VIP client"  <- Internal
}
```

The client may filter these fields in the UI, but the API response contains them. Always examine raw API responses.

### HTTP Verb Tampering

APIs may enforce authorization differently depending on the HTTP method used.

```
# Blocked
DELETE /api/posts/123    -> 403 Forbidden

# Try alternative verbs
POST /api/posts/123      with {"_method": "DELETE"}
PATCH /api/posts/123     with partial update to {"deleted": true}
OPTIONS /api/posts/123   may reveal allowed methods
HEAD /api/posts/123      may bypass logging
X-HTTP-Method-Override: DELETE
X-Method-Override: DELETE
```

Test every endpoint with all standard HTTP methods (GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD) to identify inconsistent authorization.

### Rate Limiting and Resource Exhaustion

```
# Test rate limiting presence
for i in $(seq 1 1000); do
  curl -s -o /dev/null -w "%{http_code}" https://api.target.com/api/login
done

# Common rate limit bypass techniques:
# 1. IP rotation headers
X-Forwarded-For: 127.0.0.1
X-Real-IP: 10.0.0.1
X-Originating-IP: 192.168.1.1

# 2. Case variation in paths
/api/login vs /API/login vs /api/Login

# 3. Adding meaningless parameters
/api/login?dummy=1 vs /api/login?dummy=2

# 4. Path normalization
/api/./login or /api//login or /api/login/
```

### Pagination Manipulation

```
# Normal pagination
GET /api/users?page=1&per_page=20

# Data harvesting — request excessive page sizes
GET /api/users?page=1&per_page=10000

# Negative or zero values
GET /api/users?page=0&per_page=-1

# Alternative pagination parameters
GET /api/users?limit=999999&offset=0
GET /api/users?start=0&count=all
```

### API Versioning Exploitation

```
# Current version with proper security controls
GET /api/v3/users/me

# Older versions may lack security patches
GET /api/v1/users/me
GET /api/v2/users/me

# Version in header
Accept: application/vnd.api.v1+json

# Version in subdomain
https://v1.api.target.com/users/me
```

Deprecated API versions frequently lack modern security controls (rate limiting, input validation, authorization checks) that were added in later versions.

### Content-Type Confusion

```
# Standard JSON request
POST /api/users HTTP/1.1
Content-Type: application/json
{"name": "test", "role": "admin"}

# Try XML (may enable XXE)
POST /api/users HTTP/1.1
Content-Type: application/xml
<user><name>test</name><role>admin</role></user>

# Try form-encoded (may bypass JSON schema validation)
POST /api/users HTTP/1.1
Content-Type: application/x-www-form-urlencoded
name=test&role=admin

# Try multipart
POST /api/users HTTP/1.1
Content-Type: multipart/form-data; boundary=----
```

Content-type switching can bypass input validation, WAF rules, and deserialization protections.

### Improper Inventory Management

Undocumented API endpoints present significant risk. Discovery techniques:

- Analyze JavaScript bundles for API calls
- Check for exposed Swagger/OpenAPI specs at standard paths
- Use kiterunner for API-aware path brute forcing
- Monitor API traffic during full application usage
- Check for shadow APIs (older or internal versions)
- Review API gateway configurations if accessible

**Common documentation endpoint paths:**
```
/swagger.json
/openapi.json
/api-docs
/swagger-ui/
/swagger-ui.html
/redoc
/docs
/api/docs
/v1/api-docs
/v2/api-docs
/v3/api-docs
/.well-known/openapi
/graphql (if GraphQL coexists)
```

**Kiterunner for API path discovery:**
```bash
# Kiterunner uses API-aware wordlists that include common
# REST patterns like /api/v1/users/{id}/profile
kr scan https://target.com -w routes-large.kite -x 20

# Brute force with custom wordlist
kr brute https://target.com -w custom-api-paths.txt

# Replay interesting findings
kr kb replay -i <request_id>
```

### Parameter Pollution and Duplicate Parameters

```bash
# HTTP Parameter Pollution — send the same parameter multiple times
GET /api/users?id=1001&id=1002

# Different frameworks handle duplicates differently:
# Express/Node.js: id = [1001, 1002] (array)
# PHP: id = 1002 (last value)
# ASP.NET: id = "1001,1002" (comma-joined)
# Python/Flask: id = 1001 (first value)

# Exploit: bypass authorization by confusing parameter parsing
# Gateway checks id=1001 (authorized), backend uses id=1002 (different user)
GET /api/users?id=1001&id=1002

# JSON parameter pollution
POST /api/users
{"id": 1001, "id": 1002}
# Some parsers use first occurrence, others use last
```

### Practical Tooling

**Burp Suite workflow for API testing:**
1. Import OpenAPI/Swagger spec into Burp (Target > Import)
2. Use Scanner for automated vulnerability detection on API endpoints
3. Use Repeater to manually test authorization for each endpoint
4. Use Intruder with Sniper mode for BOLA (iterate over object IDs)
5. Use Comparer to diff responses between different user sessions
6. Use Logger++ extension to filter and analyze API traffic patterns

**Postman for API testing:**
```
# Import API collection or build from intercepted traffic
# Create environment variables for different user sessions
# Use Collection Runner to test all endpoints systematically
# Pre-request scripts can automate token refresh
# Test scripts validate response codes and data leakage
```

**curl for targeted testing:**
```bash
# Save and reuse authentication
TOKEN="eyJhbGciOi..."

# Test BOLA across a range of IDs
for id in $(seq 1000 1050); do
  STATUS=$(curl -s -o /dev/null -w "%{http_code}" \
    -H "Authorization: Bearer $TOKEN" \
    "https://api.target.com/api/v2/orders/$id")
  echo "ID $id: $STATUS"
done

# Test all HTTP methods on a single endpoint
for method in GET POST PUT PATCH DELETE OPTIONS HEAD; do
  STATUS=$(curl -s -o /dev/null -w "%{http_code}" \
    -X $method \
    -H "Authorization: Bearer $TOKEN" \
    "https://api.target.com/api/v2/users/1001")
  echo "$method: $STATUS"
done
```

## Detection & Mitigation Awareness

**What defenders monitor:**
- Unusual API call patterns (sequential ID enumeration)
- High-volume requests from single sources
- Access to deprecated API versions
- HTTP method mismatches for endpoints
- Large response payloads indicating data exposure
- Requests with unexpected Content-Type headers

**Evasion considerations:**
- Randomize request timing to avoid pattern detection
- Use realistic User-Agent strings
- Avoid sequential ID enumeration — use random sampling
- Mix legitimate and test requests
- Respect rate limits during reconnaissance phases

**Common API security controls:**
- API gateways with rate limiting and authentication enforcement
- Request/response schema validation
- Object-level authorization middleware
- API inventory management and versioning policies
- WAF rules tuned for API traffic patterns

## Cross-References

- [IDOR Testing](../05-authorization-attacks/idor.md) — Detailed IDOR/BOLA exploitation techniques
- [API Schema Discovery](../03-mapping-and-analysis/api-schema-discovery.md) — Finding and analyzing API documentation
- [GraphQL Attacks](graphql-attacks.md) — Testing non-REST API architectures
- [JWT Attacks](../04-authentication-attacks/jwt-attacks.md) — Token-based authentication exploitation
- [Microservices Security](microservices-security.md) — Service-to-service API testing

## References

- OWASP API Security Top 10 (2023)
- OWASP Web Security Testing Guide — WSTG-INPV-01
- PortSwigger Web Security Academy — API Testing
- kiterunner — API-aware content discovery (github.com/assetnote/kiterunner)
- Postman API Testing documentation
- "Hacking APIs" by Corey J. Ball (No Starch Press)
