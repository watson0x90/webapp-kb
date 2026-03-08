← [08 — Server-Side Attacks](../08-server-side-attacks/README.md) | Section 09 — API and Modern Stack | [10 — Business Logic](../10-business-logic/README.md) →

---

# Section 09 — API and Modern Stack

> **OWASP Testing Guide Reference:** OWASP API Security Top 10 (2023)

## Table of Contents

| Topic | File | OWASP WSTG ID | Detection Risk | Impact Risk | Description |
|-------|------|---------------|----------------|-------------|-------------|
| REST API Testing | [rest-api-testing.md](./rest-api-testing.md) | WSTG-INPV-01 | Medium | High | REST-specific vulnerabilities, mass assignment, verb tampering |
| GraphQL Attacks | [graphql-attacks.md](./graphql-attacks.md) | WSTG-INPV-01 | Low | High | Introspection, batching attacks, injection, authorization bypass, DoS |
| gRPC Testing | [grpc-testing.md](./grpc-testing.md) | N/A | Low | High | gRPC reflection, protobuf manipulation, insecure channels |
| WebSocket Testing | [websocket-testing.md](./websocket-testing.md) | WSTG-CLNT-10 | Low | High | WebSocket security, message injection, authentication gaps |
| SPA Security | [spa-security.md](./spa-security.md) | WSTG-CLNT-01 | Low | Medium | SPA-specific issues, client-side routing bypass, state management leaks |
| Serverless Testing | [serverless-testing.md](./serverless-testing.md) | N/A | Low | High | Lambda/Functions injection, event data poisoning, cold start abuse |
| Mobile API Backend | [mobile-api-backend.md](./mobile-api-backend.md) | N/A | Low | High | Mobile API differences, certificate pinning bypass, API key extraction |
| Microservices Security | [microservices-security.md](./microservices-security.md) | N/A | Low | High | Service mesh bypass, inter-service auth, shared secret abuse |

## Section Overview

Security testing for modern application architectures including REST/GraphQL/gRPC APIs, single-page applications, serverless functions, and microservices patterns.
