# API Schema Discovery

> **OWASP Mapping:** WSTG-INFO-10 — Map Application Architecture
> **OWASP Top 10:** N/A (Reconnaissance Phase)
> **CWE:** N/A
> **Detection Risk:** Low
> **Impact Risk:** Low

---

## Strategic Overview

API schema discovery reveals the complete contract between client and server, including endpoints, methods, parameters, data types, and authentication requirements that may not be visible through normal application usage. Modern applications increasingly rely on APIs (REST, GraphQL, gRPC, SOAP) as their primary interface, making schema discovery a critical step that often uncovers undocumented endpoints, deprecated but still active functionality, and overly permissive configurations.

When developers expose API documentation (Swagger/OpenAPI, GraphQL introspection, WSDL), they inadvertently provide attackers with a comprehensive map of the attack surface. Even when documentation is hidden, API schemas can be reconstructed through traffic analysis, wordlist enumeration, and public repository searches.

## Technical Deep-Dive

### OpenAPI/Swagger Endpoint Discovery

OpenAPI (formerly Swagger) specifications describe REST APIs in machine-readable format. These files are frequently left accessible in production.

**Common Swagger/OpenAPI paths:**
```bash
# Check all common documentation paths
PATHS=(
    "/swagger.json"
    "/swagger/v1/swagger.json"
    "/swagger-ui.html"
    "/swagger-ui/"
    "/api-docs"
    "/api-docs.json"
    "/v2/api-docs"
    "/v3/api-docs"
    "/openapi.json"
    "/openapi.yaml"
    "/openapi/v3"
    "/docs"
    "/redoc"
    "/api/swagger.json"
    "/api/swagger-ui.html"
    "/api/v1/swagger.json"
    "/api/v2/swagger.json"
    "/.well-known/openapi.json"
    "/swagger-resources"
    "/swagger-resources/configuration/ui"
)

for path in "${PATHS[@]}"; do
    status=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com${path}")
    if [ "$status" != "404" ] && [ "$status" != "403" ]; then
        echo "[${status}] https://target.com${path}"
    fi
done
```

**Analyzing OpenAPI specifications:**
```bash
# Download and parse the spec
curl -s https://target.com/swagger.json | jq '.paths | keys[]'

# List all endpoints with their methods
curl -s https://target.com/swagger.json | jq -r '.paths | to_entries[] | .key as $path | .value | to_entries[] | "\(.key | ascii_upcase) \($path)"'

# Extract all defined schemas/models
curl -s https://target.com/swagger.json | jq '.definitions // .components.schemas | keys[]'

# Find endpoints requiring no authentication
curl -s https://target.com/swagger.json | jq -r '.paths | to_entries[] | .key as $path | .value | to_entries[] | select(.value.security == [] or .value.security == null) | "\(.key | ascii_upcase) \($path)"'
```

**What to look for in OpenAPI specs:**
- Admin or internal endpoints exposed alongside public ones
- Endpoints with no security requirements defined
- Deprecated endpoints still listed (often still functional)
- Overly permissive data models (fields that should not be writable)
- Server URLs revealing internal hostnames or staging environments

### Importing API Schemas into Burp and Postman

**Burp Suite:**
1. Navigate to Target > Site map
2. Right-click the target > "Import from" > "OpenAPI definition"
3. Provide the URL or paste the specification content
4. Burp will create site map entries for all defined endpoints
5. Configure authentication in Project options > Sessions for authenticated scanning

**Postman:**
1. File > Import > paste OpenAPI URL or upload file
2. Postman generates a collection with all endpoints
3. Configure environment variables for base URL and authentication
4. Use Collection Runner to test all endpoints systematically
5. Export results for documentation

```bash
# Convert OpenAPI spec to Postman collection via CLI
npx openapi-to-postmanv2 -s swagger.json -o postman-collection.json

# Import into Postman via API (if using Postman API)
curl -X POST "https://api.getpostman.com/collections" \
  -H "X-Api-Key: YOUR_KEY" \
  -H "Content-Type: application/json" \
  -d @postman-collection.json
```

### GraphQL Introspection

GraphQL APIs often expose their entire schema through introspection queries, providing complete knowledge of types, queries, mutations, and subscriptions.

**Basic introspection query:**
```graphql
{
  __schema {
    queryType { name }
    mutationType { name }
    types {
      name
      kind
      fields {
        name
        args {
          name
          type { name kind ofType { name } }
        }
        type { name kind ofType { name } }
      }
    }
  }
}
```

**Sending introspection via curl:**
```bash
# Standard introspection query
curl -s -X POST https://target.com/graphql \
  -H "Content-Type: application/json" \
  -d '{"query":"{ __schema { queryType { name } mutationType { name } types { name kind fields { name args { name type { name kind ofType { name } } } type { name kind ofType { name } } } } } }"}' | jq .

# Minimal type enumeration
curl -s -X POST https://target.com/graphql \
  -H "Content-Type: application/json" \
  -d '{"query":"{ __schema { types { name } } }"}' | jq '.data.__schema.types[].name'
```

**Common GraphQL endpoint paths:**
```
/graphql
/graphiql
/v1/graphql
/api/graphql
/query
/gql
/graphql/console
/playground
```

### GraphQL Schema Extraction and Analysis

**Using graphql-cop for security analysis:**
```bash
# Install graphql-cop
pip install graphql-cop

# Run security checks against GraphQL endpoint
python -m graphql_cop -t https://target.com/graphql

# Checks performed:
# - Introspection enabled
# - Field suggestions enabled (information disclosure)
# - Query depth limit
# - Query complexity limit
# - Batch query support
# - Debug mode enabled
```

**Using InQL (Burp extension):**
1. Install InQL from BApp Store
2. InQL Scanner tab > Enter GraphQL endpoint URL
3. InQL generates:
   - Complete schema documentation
   - Individual query/mutation templates
   - Point-and-click query generation
4. Send generated queries to Repeater for testing

**Manual schema analysis priorities:**
- Mutations that modify data (create, update, delete operations)
- Queries that return user data (potential IDOR)
- Subscription endpoints (real-time data exposure)
- Nested queries that could cause DoS (query depth)
- Custom scalar types (potential injection points)

**Bypassing disabled introspection:**
```bash
# Try alternative introspection methods
# GET request with query parameter
curl -s "https://target.com/graphql?query=\{__schema\{types\{name\}\}\}"

# POST with different content type
curl -s -X POST https://target.com/graphql \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d 'query={__schema{types{name}}}'

# Try __type query instead of full introspection
curl -s -X POST https://target.com/graphql \
  -H "Content-Type: application/json" \
  -d '{"query":"{ __type(name: \"User\") { name fields { name type { name } } } }"}'

# Use field suggestion errors to enumerate fields
# Send queries with intentionally misspelled field names
# Error messages may suggest valid field names
curl -s -X POST https://target.com/graphql \
  -H "Content-Type: application/json" \
  -d '{"query":"{ usr { id } }"}'
# Response: "Did you mean 'user'?"
```

### WSDL/WADL Discovery for SOAP Services

Legacy and enterprise applications frequently use SOAP APIs with WSDL descriptions.

```bash
# Common WSDL discovery paths
curl -s "https://target.com/service?wsdl"
curl -s "https://target.com/ws/service?wsdl"
curl -s "https://target.com/soap/service?wsdl"
curl -s "https://target.com/services/"

# WADL discovery for REST-like XML services
curl -s "https://target.com/application.wadl"
curl -s "https://target.com/api/application.wadl"

# Parse WSDL to extract operations
curl -s "https://target.com/service?wsdl" | grep -oP 'name="[^"]*"' | sort -u
```

**WSDL analysis:**
- List all operations (methods) exposed by the service
- Identify input/output message types and their structures
- Note any operations that modify data or access sensitive resources
- Check for WS-Security headers or lack thereof
- Look for debugging or testing operations left enabled

### Undocumented Endpoint Enumeration

When no schema is available, enumerate endpoints through wordlist-based discovery and method fuzzing.

**Using kiterunner for API discovery:**
```bash
# Install kiterunner
# https://github.com/assetnote/kiterunner

# Scan with built-in wordlists (API-specific)
kr scan https://target.com/api -w routes-large.kite -x 20

# Scan with custom wordlist
kr brute https://target.com/api -w custom-api-words.txt -x 20

# Method-based probing (try all HTTP methods)
kr scan https://target.com -w routes-small.kite --fail-status-codes 404,403
```

**Manual method fuzzing:**
```bash
# Test all HTTP methods against discovered endpoints
for method in GET POST PUT PATCH DELETE OPTIONS HEAD; do
    echo -n "${method} /api/users: "
    curl -s -o /dev/null -w "%{http_code}" -X ${method} https://target.com/api/users
    echo ""
done

# Check OPTIONS for allowed methods
curl -s -I -X OPTIONS https://target.com/api/users | grep -i "allow:"
```

### API Versioning Discovery

Applications often maintain multiple API versions, with older versions having weaker security controls.

```bash
# Test version path patterns
for v in v0 v1 v2 v3 v4 v5 beta alpha internal; do
    status=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com/api/${v}/users")
    echo "[${status}] /api/${v}/users"
done

# Header-based versioning
curl -s -H "API-Version: 1" https://target.com/api/users
curl -s -H "Accept: application/vnd.api.v1+json" https://target.com/api/users
curl -s -H "X-API-Version: 2023-01-01" https://target.com/api/users

# Query parameter versioning
curl -s "https://target.com/api/users?version=1"
curl -s "https://target.com/api/users?api-version=2023-01-01"
```

### gRPC Reflection for Service Discovery

gRPC services may have server reflection enabled, allowing enumeration of available services and methods.

```bash
# Install grpcurl
# https://github.com/fullstorydev/grpcurl

# List all available services via reflection
grpcurl -plaintext target.com:50051 list

# Describe a specific service
grpcurl -plaintext target.com:50051 describe myapp.UserService

# Describe a specific method
grpcurl -plaintext target.com:50051 describe myapp.UserService.GetUser

# Call a method
grpcurl -plaintext -d '{"user_id": 1}' target.com:50051 myapp.UserService.GetUser
```

### Postman Collection Discovery

Developers sometimes publish Postman collections or environment files publicly.

```bash
# Search GitHub for leaked Postman collections
# GitHub search: "target.com" filename:postman_collection.json
# GitHub search: "target.com" filename:postman_environment.json

# Check Postman public workspace search
# https://www.postman.com/search?q=target-company

# Common locations on target servers
curl -s https://target.com/postman_collection.json
curl -s https://target.com/api/postman_collection.json
curl -s https://target.com/docs/postman_collection.json
```

### Burp Suite API Workflow

**Importing OpenAPI Specs:**
1. Target > Site map > right-click target host
2. "Engagement tools" > "Discover content" for active discovery
3. Or Target > right-click > "Import" > "OpenAPI definition"
4. Imported endpoints appear in site map ready for testing

**API Scanning Configuration:**
1. After importing API schema, right-click imported items
2. "Scan" > configure scan type (Active scan for vulnerabilities)
3. Under "Scan configuration":
   - Enable "Audit checks" for API-specific issues
   - Configure authentication handling
   - Set appropriate rate limits for API endpoints
4. Review results in Dashboard > Issues

**Manual API Testing in Repeater:**
1. Send any API request to Repeater
2. Modify parameters, headers, and body content
3. Test authentication bypass by removing/modifying tokens
4. Test for mass assignment by adding extra JSON fields
5. Test for IDOR by modifying resource identifiers

## Detection & Mitigation Awareness

API schema discovery generates minimal suspicious traffic when accessing intentionally published documentation. Active enumeration is slightly more detectable.

**What defenders may notice:**
- Requests to documentation paths (swagger, api-docs)
- Full introspection queries on GraphQL endpoints
- Rapid enumeration of versioned API paths
- gRPC reflection requests from non-application clients
- Downloads of WSDL files from non-standard user agents

**Mitigation recommendations:**
- Disable API documentation endpoints in production
- Disable GraphQL introspection in production
- Disable gRPC server reflection in production
- Remove Postman collections and environment files from repositories
- Implement authentication on API documentation endpoints if they must remain
- Monitor for introspection queries and documentation access
- Deprecate and fully remove old API versions rather than leaving them active
- Use API gateways to enforce consistent security policies across versions

## Cross-References

- [REST API Testing](../09-api-and-modern-stack/rest-api-testing.md)
- [GraphQL Attacks](../09-api-and-modern-stack/graphql-attacks.md)

## References

- OWASP WSTG: Map Application Architecture (WSTG-INFO-10)
- OWASP API Security Top 10 (2023)
- OpenAPI Specification: https://spec.openapis.org/oas/latest.html
- GraphQL Introspection: https://graphql.org/learn/introspection/
- Kiterunner: https://github.com/assetnote/kiterunner
- graphql-cop: https://github.com/dolevf/graphql-cop
- InQL: https://github.com/doyensec/inern-ql
- grpcurl: https://github.com/fullstorydev/grpcurl
- PortSwigger: API Testing Methodology
