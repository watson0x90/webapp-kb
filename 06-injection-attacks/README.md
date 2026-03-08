← [Previous Section](../05-authorization-attacks/README.md) | Section 06 — Injection Attacks | [Next Section](../07-client-side-attacks/README.md) →

---

# Section 06 — Injection Attacks

> **OWASP Testing Guide Reference:** WSTG-INPV (Input Validation Testing)

## Table of Contents

| Topic | File | OWASP WSTG ID | Detection Risk | Impact Risk | Description |
|-------|------|---------------|----------------|-------------|-------------|
| SQL Injection | [sql-injection.md](./sql-injection.md) | WSTG-INPV-05 | High | Critical | Union, blind (boolean/time), error-based, second-order, out-of-band |
| NoSQL Injection | [nosql-injection.md](./nosql-injection.md) | WSTG-INPV-05 | Medium | High | MongoDB/CouchDB operator injection, authentication bypass |
| Command Injection | [command-injection.md](./command-injection.md) | WSTG-INPV-12 | High | Critical | OS command injection, blind command injection, argument injection |
| LDAP Injection | [ldap-injection.md](./ldap-injection.md) | WSTG-INPV-06 | Medium | High | LDAP filter injection, authentication bypass |
| Server-Side Template Injection | [ssti.md](./ssti.md) | WSTG-INPV-18 | Medium | Critical | Jinja2, Twig, Freemarker, Pebble, Velocity exploitation |
| XPath Injection | [xpath-injection.md](./xpath-injection.md) | WSTG-INPV-09 | Medium | High | XPath query manipulation, data extraction |
| Header Injection | [header-injection.md](./header-injection.md) | WSTG-INPV-15 | Medium | Medium | Host header injection, CRLF injection, HTTP response splitting |
| Expression Language Injection | [expression-language-injection.md](./expression-language-injection.md) | WSTG-INPV-11 | Medium | Critical | EL injection (Spring, JSP), SpEL, OGNL exploitation |

## Section Overview

Server-side injection attacks targeting various interpreters and processors, from SQL databases to template engines, representing some of the highest-impact vulnerabilities in web applications.
