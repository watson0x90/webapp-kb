# API Error Information Disclosure

> **OWASP Mapping:** WSTG-ERRH-01 — Testing for Improper Error Handling
> **OWASP Top 10:** A05:2021 — Security Misconfiguration
> **CWE:** CWE-209 — Generation of Error Message Containing Sensitive Information
> **Detection Risk:** Low
> **Impact Risk:** Medium

---

## Strategic Overview

APIs present unique error handling challenges because they return structured data (JSON, XML) rather than rendered HTML pages, and error responses are often consumed programmatically rather than displayed to users. This creates a tendency for developers to include detailed diagnostic information in error payloads, assuming only the intended client application will process them. In practice, any attacker with access to the API can observe these responses directly.

API error disclosure is particularly impactful in modern architectures where microservices communicate through APIs. An error from a downstream service may be forwarded verbatim to the client, exposing internal service names, database details, and infrastructure topology. GraphQL APIs compound this problem by providing schema-aware suggestions in error messages, effectively leaking the API schema even when introspection is disabled.

The detection risk remains Low because API error probing resembles normal API usage with malformed requests -- a pattern that is common and difficult to distinguish from legitimate client bugs.

## Technical Deep-Dive

### REST API Verbose Error Responses

**Stack Traces in JSON Responses:**

Many frameworks include stack traces in JSON error responses when not properly configured:

```json
{
  "error": "InternalServerError",
  "message": "Cannot read properties of undefined (reading 'email')",
  "stack": "TypeError: Cannot read properties of undefined (reading 'email')\n    at UserService.getProfile (/app/src/services/user.service.js:47:32)\n    at async UserController.handleGetProfile (/app/src/controllers/user.controller.js:23:18)\n    at async /app/node_modules/express/lib/router/layer.js:95:5",
  "statusCode": 500
}
```

**Spring Boot REST Error:**
```json
{
  "timestamp": "2026-03-08T14:22:15.123+00:00",
  "status": 500,
  "error": "Internal Server Error",
  "trace": "org.springframework.dao.DataIntegrityViolationException: could not execute statement; SQL [n/a]; constraint [uk_users_email]; nested exception is org.hibernate.exception.ConstraintViolationException: could not execute statement\n\tat org.springframework.orm.jpa.vendor.HibernateJpaDialect.convertHibernateAccessException(HibernateJpaDialect.java:276)\n\tat org.springframework.orm.jpa.vendor.HibernateJpaDialect.translateExceptionIfPossible(HibernateJpaDialect.java:233)",
  "message": "could not execute statement; SQL [n/a]; constraint [uk_users_email]",
  "path": "/api/v1/users"
}
```

This reveals: database constraint names (`uk_users_email`), ORM layer (Hibernate), Spring version patterns, and the SQL operation being attempted.

**Django REST Framework Error:**
```json
{
  "detail": "OperationalError at /api/users/\nno such column: auth_user.mfa_secret\n\nRequest Method: GET\nDjango Version: 4.2.7\nException Location: /app/venv/lib/python3.11/site-packages/django/db/backends/sqlite3/base.py, line 328\nPython Executable: /app/venv/bin/python"
}
```

### GraphQL Error Messages

GraphQL APIs are particularly prone to information disclosure through error messages.

**Schema Leakage via Suggestions:**

When introspection is disabled, GraphQL still provides field suggestions:

```json
POST /graphql
{"query": "{ user { passwor } }"}

Response:
{
  "errors": [
    {
      "message": "Cannot query field \"passwor\" on type \"User\". Did you mean \"password\", \"passwordHash\", or \"passwordResetToken\"?",
      "locations": [{"line": 1, "column": 10}]
    }
  ]
}
```

This "Did you mean...?" feature reveals field names even without introspection access. Systematic fuzzing builds the schema:

```json
{"query": "{ user { a } }"}
-- "Did you mean \"address\", \"age\", \"apiKey\", or \"accountStatus\"?"

{"query": "{ user { s } }"}
-- "Did you mean \"ssn\", \"salary\", \"secretQuestion\", or \"status\"?"
```

**Tools for GraphQL Schema Extraction via Suggestions:**
- Clairvoyance: automated field name enumeration using suggestion responses
- graphql-cop: GraphQL security auditing tool

**Type System Errors:**
```json
{"query": "mutation { updateUser(id: \"abc\") { id } }"}

{
  "errors": [{
    "message": "Variable \"$id\" got invalid value \"abc\"; Int cannot represent non-integer value: \"abc\"",
    "extensions": {
      "code": "BAD_USER_INPUT",
      "field": "updateUser",
      "argument": "id",
      "expectedType": "Int!"
    }
  }]
}
```

**Resolver Errors Exposing Backend:**
```json
{
  "errors": [{
    "message": "connect ECONNREFUSED 10.0.1.50:5432",
    "path": ["user", "orders"],
    "extensions": {
      "code": "INTERNAL_SERVER_ERROR",
      "exception": {
        "message": "connect ECONNREFUSED 10.0.1.50:5432",
        "stacktrace": ["Error: connect ECONNREFUSED 10.0.1.50:5432", "at TCPConnectWrap.afterConnect"]
      }
    }
  }]
}
```

This reveals: internal database IP address and port, that PostgreSQL is used, and the specific resolver that failed.

### Validation Error Messages

Validation errors frequently reveal internal field names and data structures:

```json
POST /api/users
{"email": "invalid"}

{
  "errors": {
    "email": ["The email field must be a valid email address."],
    "internal_role_id": ["The internal_role_id field is required."],
    "department_code": ["The department_code must be one of: ENG, MKT, FIN, HR, EXEC."],
    "clearance_level": ["The clearance_level must be between 1 and 5."]
  }
}
```

Information revealed: internal field names not exposed in documentation, valid values for enumerated fields, business logic constraints, and fields that exist but are not part of the public API.

**Enum Value Disclosure:**
```json
{
  "error": "Invalid value for 'status'. Allowed values: draft, pending_review, approved, rejected, archived, soft_deleted"
}
```

### Internal Service Error Forwarding

In microservice architectures, errors from internal services are often forwarded to the client:

```json
{
  "error": "Upstream service error",
  "details": {
    "service": "payment-service",
    "host": "payment-svc.internal.cluster.local:8443",
    "error": "Connection timeout after 30000ms to payment-gateway.stripe.internal",
    "trace_id": "abc123def456"
  }
}
```

**Gateway Error Forwarding:**
```json
{
  "error": "Bad Gateway",
  "upstream": "http://10.0.2.100:3000/internal/process",
  "upstream_status": 500,
  "upstream_response": {
    "error": "MongoServerError: E11000 duplicate key error collection: prod.transactions index: tx_ref_1 dup key: { tx_ref: \"TXN-2026-001234\" }"
  }
}
```

This reveals: internal service names and URLs, database technology (MongoDB), collection names, index names, and data patterns.

### Error Codes Revealing Business Logic

Application-specific error codes can reveal business rules:

```json
{
  "error_code": "ACCT_FROZEN_FRAUD",
  "message": "This action cannot be completed"
}

{
  "error_code": "TRANSFER_LIMIT_DAILY_50000",
  "message": "Transaction limit exceeded"
}

{
  "error_code": "KYC_LEVEL_INSUFFICIENT_TIER2",
  "message": "Additional verification required"
}
```

These error codes reveal: fraud detection status, exact transaction limits, KYC tier structure, and internal business logic classifications.

### Rate Limit Error Messages

Rate limiting errors often disclose exact thresholds:

```json
{
  "error": "Rate limit exceeded",
  "message": "You have exceeded the rate limit of 100 requests per minute",
  "retry_after": 45,
  "limit": 100,
  "remaining": 0,
  "window": "60s"
}
```

```
HTTP/1.1 429 Too Many Requests
X-RateLimit-Limit: 1000
X-RateLimit-Remaining: 0
X-RateLimit-Reset: 1709913600
Retry-After: 45
```

Knowing exact rate limits allows attackers to calibrate their attacks just below the threshold.

### Database-Specific Errors Through API

Database errors surfaced through API responses:

```json
{
  "error": "DatabaseError",
  "message": "SQLSTATE[23000]: Integrity constraint violation: 1062 Duplicate entry 'admin@company.com' for key 'users.email_unique'",
  "code": "ER_DUP_ENTRY"
}
```

```json
{
  "error": "MongoError",
  "message": "E11000 duplicate key error collection: app_prod.users index: email_1 dup key: { email: \"existing@company.com\" }",
  "code": 11000
}
```

MongoDB errors reveal collection names, index names, and existing data values.

### SOAP Fault Messages

SOAP APIs return structured fault messages:

```xml
<soap:Fault>
  <faultcode>soap:Server</faultcode>
  <faultstring>System.Data.SqlClient.SqlException: Login failed for user 'sa'.
    at System.Data.SqlClient.SqlInternalConnection.OnError(...)
    at System.Data.SqlClient.TdsParser.ThrowExceptionAndWarning(...)
  </faultstring>
  <detail>
    <ExceptionType>System.Data.SqlClient.SqlException</ExceptionType>
    <ServerName>SQL-PROD-01\MSSQLSERVER</ServerName>
    <DatabaseName>CustomerDB</DatabaseName>
  </detail>
</soap:Fault>
```

This reveals: SQL Server instance name, database name, authentication user, and full .NET stack trace.

### Environment-Specific Error Levels

APIs often return different error detail based on configuration:

**Development:**
```json
{
  "error": "ValidationError",
  "message": "Invalid input",
  "stack": "...",
  "sql_query": "SELECT * FROM users WHERE id = $1",
  "request_context": { "user_agent": "...", "ip": "..." }
}
```

**Production (properly configured):**
```json
{
  "error": "ValidationError",
  "message": "Invalid input",
  "request_id": "req-abc-123"
}
```

**Testing for environment leakage:**
```
-- Try forcing debug mode via headers
GET /api/users HTTP/1.1
X-Debug: true
X-Debug-Mode: 1
Debug: true

-- Try via query parameters
GET /api/users?debug=true
GET /api/users?verbose=true
GET /api/users?_debug=1
```

### Systematic API Error Harvesting

Methodology for comprehensive API error collection:

1. **Send requests with missing required fields** - one field omitted at a time
2. **Send wrong data types** - strings for integers, arrays for objects, etc.
3. **Send boundary values** - empty strings, zero, negative numbers, MAX_INT
4. **Probe with special characters** - quotes, semicolons, angle brackets in every parameter
5. **Test authentication edge cases** - expired tokens, malformed JWTs, tokens from other environments
6. **Try unauthorized operations** - access other users' resources, admin endpoints
7. **Send malformed JSON/XML** - unclosed brackets, invalid encoding, null bytes
8. **Manipulate Content-Type** - send JSON to XML endpoint and vice versa

## Detection & Mitigation Awareness

**Burp Suite Techniques:**
- Response analysis: grep for patterns like `"stack"`, `"trace"`, `"stacktrace"`, `"exception"`, `Traceback`, `at com.`, `at org.`
- Passive Scanner flags verbose API error responses
- Intruder: systematically test parameters with error-triggering payloads, grep match for disclosure
- Repeater: manually manipulate requests to trigger various error conditions
- Response comparison: compare error responses between environments (staging vs production)
- Extensions: GraphQL Raider for GraphQL-specific error analysis

**Detection Indicators:**
- Rapid succession of malformed API requests from a single source
- Requests with deliberately malformed JSON or unexpected content types
- Sequential single-field omission pattern in requests
- GraphQL queries with non-existent field names (suggestion harvesting)

**Common Mitigations to Verify:**
- Centralized error handling middleware that sanitizes all error responses
- Generic error messages with correlation IDs for server-side debugging
- GraphQL: disable suggestions in production (`fieldSuggestions: false` in Apollo Server)
- API gateway error response transformation
- Separate error detail levels for development/staging/production
- Monitoring and alerting on error rate patterns

## Cross-References

- [Verbose Errors](verbose-errors.md) - General verbose error exploitation techniques
- [GraphQL Attacks](../09-api-and-modern-stack/graphql-attacks.md) - GraphQL introspection and query exploitation
- [REST API Testing](../09-api-and-modern-stack/rest-api-testing.md) - REST API security testing methodology
- [SQL Injection](../06-injection-attacks/sql-injection.md) - Error-based SQL injection through API responses

## References

- OWASP Testing Guide: Testing for Improper Error Handling (WSTG-ERRH-01)
- OWASP API Security Top 10 2023: API8 Security Misconfiguration
- CWE-209: Generation of Error Message Containing Sensitive Information
- GraphQL Specification: Error Handling
- Apollo Server Documentation: Error Handling and Masking
- Clairvoyance: GraphQL Field Enumeration Tool
- PortSwigger: API Testing Methodology
