← [Previous Section](../06-injection-attacks/README.md) | Section 07 — Client-Side Attacks | [Next Section](../08-server-side-attacks/README.md) →

---

# Section 07 — Client-Side Attacks

> **OWASP Testing Guide Reference:** WSTG-CLNT (Client-Side Testing)

## Table of Contents

| Topic | File | OWASP WSTG ID | Detection Risk | Impact Risk | Description |
|-------|------|---------------|----------------|-------------|-------------|
| Reflected XSS | [xss-reflected.md](./xss-reflected.md) | WSTG-INPV-01 | High | Medium | Reflected XSS, context-aware payloads, filter bypass |
| Stored XSS | [xss-stored.md](./xss-stored.md) | WSTG-INPV-02 | Medium | High | Stored/persistent XSS, rich text editors, file upload XSS |
| DOM XSS | [xss-dom.md](./xss-dom.md) | WSTG-CLNT-01 | Low | Medium | DOM-based XSS, source-sink analysis, DOM Invader |
| CSRF | [csrf.md](./csrf.md) | WSTG-CLNT-05 | Low | High | Cross-Site Request Forgery, token bypass, SameSite cookie bypass |
| Clickjacking | [clickjacking.md](./clickjacking.md) | WSTG-CLNT-04 | Low | Medium | UI redressing, X-Frame-Options/CSP frame-ancestors bypass |
| WebSocket Hijacking | [websocket-hijacking.md](./websocket-hijacking.md) | WSTG-CLNT-10 | Low | High | Cross-site WebSocket hijacking, message tampering |
| postMessage Abuse | [postmessage-abuse.md](./postmessage-abuse.md) | WSTG-CLNT-11 | Low | Medium | Origin validation flaws, DOM manipulation via postMessage |
| DOM Clobbering | [dom-clobbering.md](./dom-clobbering.md) | WSTG-CLNT-01 | Low | Medium | HTML injection to DOM property overwrite |
| CORS Misconfiguration | [cors-misconfiguration.md](./cors-misconfiguration.md) | WSTG-CLNT-09 | Low | High | Origin reflection, null origin, subdomain trust abuse |
| CSP Bypass | [csp-bypass.md](./csp-bypass.md) | WSTG-CLNT-13 | Low | Medium | Content Security Policy bypass, unsafe-inline, JSONP gadgets |

## Section Overview

Client-side vulnerabilities exploiting browser behavior including all forms of XSS, request forgery, and browser security policy bypasses that affect end users.
