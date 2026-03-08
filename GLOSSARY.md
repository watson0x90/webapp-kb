# Web Application Penetration Testing -- Glossary

---

## A

**Account Takeover** -- An attack where an adversary gains unauthorized control of a user account, typically through credential theft, session hijacking, or authentication bypass.

**Active Scanning** -- The process of sending crafted requests to a target application to identify vulnerabilities, as opposed to passively observing traffic.

**AJAX (Asynchronous JavaScript and XML)** -- A technique for making asynchronous HTTP requests from the browser without reloading the page, commonly targeted for interception and parameter manipulation during testing.

**Anomaly Detection (ML context)** -- The use of machine learning algorithms (Isolation Forest, DBSCAN, One-Class SVM) to identify HTTP responses that deviate significantly from baseline behavior during fuzzing campaigns, enabling automated discovery of interesting or vulnerable responses without manual review.

**API (Application Programming Interface)** -- A set of endpoints and protocols that allow software components to communicate; in web pentesting, APIs are a primary attack surface for injection, broken access control, and data exposure.

**Attack Surface** -- The totality of entry points, endpoints, parameters, and interfaces an attacker can interact with in a web application.

**Authentication** -- The process of verifying a user's identity, typically through passwords, tokens, or multi-factor mechanisms. Weaknesses here lead to unauthorized access.

**Authorization** -- The process of determining whether an authenticated user has permission to perform a specific action or access a resource.

---

## B

**BFLA (Broken Function Level Authorization)** -- A vulnerability where an application fails to enforce authorization checks at the function or API endpoint level, allowing users to invoke privileged operations.

**Blind Injection** -- An injection technique where the attacker cannot see the direct output of the injected payload but infers results through timing differences, boolean conditions, or out-of-band channels.

**BOLA (Broken Object Level Authorization)** -- A vulnerability where an application does not verify that a user is authorized to access a specific object, allowing horizontal privilege escalation by manipulating object identifiers. Also known as IDOR.

**Broken Access Control** -- A broad category of flaws where the application fails to enforce restrictions on what authenticated users are allowed to do, consistently ranked as the top OWASP risk.

**Broken Authentication** -- Weaknesses in authentication mechanisms such as weak password policies, missing brute-force protection, credential stuffing susceptibility, or improper session management.

**Brute Force** -- An attack that systematically tries all possible values (passwords, tokens, PINs) until the correct one is found. Effective when rate limiting and account lockout are absent.

**Burp Suite** -- The industry-standard web application security testing proxy by PortSwigger, used for intercepting, modifying, and replaying HTTP traffic, scanning for vulnerabilities, and automating attacks.

---

## C

**Cache Key** -- The set of HTTP request components (URL, headers, parameters) that a caching layer uses to identify and store a response. Cache key fuzzing discovers unkeyed inputs that influence responses without affecting cache identity, enabling cache poisoning attacks.

**Certificate Pinning** -- A security mechanism where an application associates a specific TLS certificate or public key with a server, preventing MITM attacks using rogue certificates. Pentesters often need to bypass it for traffic interception.

**Clickjacking** -- An attack that tricks a user into clicking on a hidden or disguised element by overlaying a transparent iframe on top of a legitimate page.

**Corpus** -- A collection of initial input samples (seed files) used as the starting point for mutation-based fuzzing. A well-curated corpus that exercises diverse code paths significantly improves fuzzing effectiveness.

**Coverage-Guided Fuzzing** -- A fuzzing approach that uses code coverage instrumentation to guide input generation, prioritizing mutations that exercise new code paths. While primarily used in binary fuzzing, the concept informs smart web fuzzing strategies.

**Content Discovery** -- The process of finding hidden files, directories, endpoints, and parameters on a web application through brute-forcing, crawling, or analyzing JavaScript files.

**Cookie** -- A small piece of data stored by the browser and sent with subsequent HTTP requests, commonly used for session management. Security attributes include HttpOnly, Secure, SameSite, and Path.

**CORS (Cross-Origin Resource Sharing)** -- A browser mechanism that uses HTTP headers to allow or restrict web pages from making requests to a different domain. Misconfigured CORS policies can lead to data theft.

**Credential Stuffing** -- An attack that uses large lists of previously breached username/password pairs to attempt login against a target application, exploiting password reuse.

**CRLF Injection** -- An attack that injects carriage return and line feed characters (\r\n) into HTTP headers, potentially enabling response splitting, header injection, or log poisoning.

**CSRF (Cross-Site Request Forgery)** -- An attack that forces an authenticated user's browser to submit an unintended request to a web application, exploiting the trust the application has in the user's browser.

**CSP (Content Security Policy)** -- An HTTP response header that instructs the browser which sources of content are allowed to load, serving as a defense-in-depth mechanism against XSS and data injection attacks.

**CWE (Common Weakness Enumeration)** -- A community-developed catalog of software and hardware weakness types, used to classify and reference vulnerability classes in a standardized way.

---

## D

**Deserialization** -- The process of converting serialized data back into objects. Insecure deserialization occurs when untrusted data is deserialized without validation, potentially leading to remote code execution.

**Directory Traversal** -- An attack that manipulates file path references (e.g., using ../) to access files and directories outside the intended scope on the server filesystem.

**DNS Rebinding** -- An attack that manipulates DNS resolution to bypass same-origin policy restrictions, allowing a malicious page to interact with internal network services through the victim's browser.

**DOM (Document Object Model)** -- The in-memory tree representation of an HTML document that JavaScript can manipulate. DOM-based vulnerabilities arise when client-side scripts process attacker-controlled data unsafely.

**DOM Clobbering** -- A technique that exploits the browser's behavior of creating global JavaScript variables from HTML element id and name attributes, potentially overwriting existing variables to alter application logic.

**DOM XSS** -- A cross-site scripting variant where the vulnerability exists entirely in client-side JavaScript code that processes attacker-controlled input (sources) and passes it to dangerous functions (sinks) without sanitization.

---

## E

**Encoding** -- The process of transforming data into a different format (URL encoding, HTML encoding, Base64, etc.). Understanding encoding is essential for crafting payloads that bypass input filters.

**Encryption** -- The process of converting plaintext into ciphertext using a cryptographic algorithm and key. In web pentesting, weak or misused encryption can expose sensitive data.

**Enumeration** -- The systematic process of extracting information such as usernames, email addresses, endpoints, or application versions from a target through deliberate probing.

**Error-Based Injection** -- An injection technique that leverages verbose error messages returned by the application or database to extract data or confirm vulnerability presence.

**Expression Language (EL)** -- A scripting language used in Java-based web frameworks (JSP, JSF) to access application data. EL injection can lead to information disclosure or remote code execution.

---

## F

**Feature Extraction (ML context)** -- The process of converting raw HTTP responses into numerical vectors (status codes, content length, timing, keyword counts) that machine learning models can process for anomaly detection and response classification during fuzzing campaigns.

**File Inclusion (LFI/RFI)** -- Vulnerabilities where an application dynamically includes files based on user input. Local File Inclusion reads server-side files; Remote File Inclusion loads external attacker-controlled files.

**File Upload** -- A feature that accepts user-supplied files. Unrestricted file upload vulnerabilities allow attackers to upload web shells, malware, or files that trigger server-side processing flaws.

**Filter Bypass** -- Techniques used to circumvent input validation, WAF rules, or sanitization routines by using alternative encodings, case variations, payload fragmentation, or logic flaws.

**Fingerprinting** -- The process of identifying the technologies, frameworks, server software, and versions used by a target application through analyzing HTTP headers, error pages, default files, and behavioral patterns.

**Forced Browsing** -- Accessing resources that are not linked in the application but exist on the server, typically by guessing or brute-forcing URLs and directory names.

**Fuzzing** -- An automated testing technique that sends large volumes of malformed, unexpected, or random data to application inputs to trigger errors, crashes, or unexpected behavior that may reveal vulnerabilities. See also: Mutation-Based Fuzzing, Generation-Based Fuzzing, Smart Fuzzing.

---

## G

**Generation-Based Fuzzing** -- A fuzzing approach that creates test inputs from scratch based on a formal specification or grammar of the expected input format (protocol definition, API schema, file format). Produces more structurally valid inputs than mutation-based fuzzing, enabling deeper application logic testing.

**Golden Ticket (web context)** -- In web SSO environments, a forged authentication token (such as a SAML assertion or Kerberos TGT) that grants unrestricted access by impersonating a trusted identity provider or KDC.

**GraphQL** -- A query language and runtime for APIs that allows clients to request specific data structures. Common attack vectors include introspection disclosure, batching attacks, query depth abuse, and injection.

**gRPC** -- A high-performance RPC framework using Protocol Buffers over HTTP/2. Security testing requires specialized tooling to intercept, decode, and manipulate binary-encoded messages.

---

## H

**Header Injection** -- An attack that injects malicious content into HTTP response headers by exploiting insufficient input validation, potentially leading to response splitting, cache poisoning, or XSS.

**HMAC (Hash-Based Message Authentication Code)** -- A cryptographic construction that combines a hash function with a secret key to verify both data integrity and authenticity. Used in token signing, API authentication, and webhook verification.

**Host Header Attack** -- An attack that manipulates the HTTP Host header to exploit applications that use it for URL generation, routing, or access control decisions, potentially enabling cache poisoning, password reset poisoning, or SSRF.

**HSTS (HTTP Strict Transport Security)** -- An HTTP response header that instructs browsers to only communicate with the server over HTTPS, mitigating protocol downgrade and cookie hijacking attacks.

**HTTP (Hypertext Transfer Protocol)** -- The foundational application-layer protocol for web communication, defining request methods, status codes, headers, and message bodies that are central to web pentesting.

**HTTP/2** -- The second major version of HTTP, featuring binary framing, multiplexing, and header compression. Its complexity introduces unique attack vectors such as HTTP/2 desync and request smuggling variants.

**HTTP Request Smuggling** -- An attack that exploits discrepancies in how front-end and back-end servers parse HTTP request boundaries (Content-Length vs. Transfer-Encoding), allowing an attacker to smuggle requests past security controls.

**HTTPS** -- HTTP over TLS, providing encrypted communication between client and server. Pentesters intercept HTTPS traffic using proxy tools with custom CA certificates installed in the browser.

---

## I

**IDOR (Insecure Direct Object Reference)** -- A vulnerability where an application exposes internal object identifiers (database IDs, filenames) in URLs or parameters without authorization checks, allowing users to access other users' data by modifying these references.

**Injection** -- A broad class of vulnerabilities where untrusted input is interpreted as code or commands by a backend processor (SQL engine, OS shell, LDAP directory, template engine, etc.).

**Input Validation** -- The process of verifying that user-supplied data conforms to expected formats, types, lengths, and ranges before processing. Insufficient input validation is the root cause of most injection vulnerabilities.

**Insecure Deserialization** -- A vulnerability where an application deserializes data from untrusted sources without proper validation, potentially allowing an attacker to manipulate object state, execute arbitrary code, or escalate privileges.

**Introspection (GraphQL)** -- A built-in GraphQL feature that allows clients to query the API schema, revealing all types, fields, queries, and mutations. Leaving introspection enabled in production exposes the full API attack surface.

---

## J

**JavaScript** -- The primary client-side scripting language of the web. In pentesting, JavaScript analysis is critical for identifying DOM-based vulnerabilities, API endpoints, secrets, and client-side logic flaws.

**JKU (JWK Set URL)** -- A JWT header parameter that specifies a URL pointing to a set of JSON Web Keys used to verify the token signature. If the application does not restrict allowed JKU values, an attacker can point it to their own key server.

**JSONP (JSON with Padding)** -- A legacy technique for cross-origin data retrieval that wraps JSON responses in a callback function. JSONP endpoints can be exploited for data theft since they bypass same-origin policy.

**JWK (JSON Web Key)** -- A JSON data structure representing a cryptographic key, used in JWT verification. Attacks include embedding attacker-controlled keys in the JWT header via the jwk parameter.

**JWT (JSON Web Token)** -- A compact, URL-safe token format used for authentication and authorization. Common attack vectors include algorithm confusion (none, HS256/RS256 mismatch), weak signing keys, JKU/JWK injection, and token replay.

---

## K

**Kerberos (web SSO context)** -- A network authentication protocol used in enterprise web SSO environments (SPNEGO/Negotiate). In web pentesting, Kerberos tickets can be intercepted, forged, or relayed to gain unauthorized access to integrated web applications.

**Key Management** -- The practices surrounding generation, storage, rotation, and revocation of cryptographic keys. Poor key management in web applications leads to token forgery, data decryption, and authentication bypass.

---

## L

**Lateral Movement (web context)** -- The process of expanding access within a web application ecosystem by pivoting from one compromised component to another, such as moving from an application server to a database, internal API, or cloud service.

**LDAP Injection** -- An attack that manipulates LDAP queries by injecting special characters into user input, potentially bypassing authentication or extracting directory information.

**LFI (Local File Inclusion)** -- A vulnerability where the application includes local server files based on user-controlled input, enabling reading of sensitive files such as /etc/passwd, application source code, or log files.

**Log Poisoning** -- A technique where an attacker injects malicious content into application or server log files, then triggers file inclusion of the poisoned log to achieve code execution.

---

## M

**Mutation-Based Fuzzing** -- A fuzzing approach that generates new test inputs by modifying (mutating) existing valid samples through operations such as bit flipping, byte insertion, block deletion, and value boundary substitution. Simpler to set up than generation-based fuzzing but may miss deeply nested logic.

**Mass Assignment** -- A vulnerability where an application binds user-supplied data directly to internal object properties without filtering, allowing attackers to modify fields they should not have access to (e.g., role, isAdmin).

**MFA (Multi-Factor Authentication)** -- An authentication scheme requiring two or more verification factors. Pentesters test for MFA bypass via race conditions, fallback mechanisms, token reuse, and social engineering.

**Microservices** -- An architectural pattern where an application is composed of small, independently deployable services communicating over APIs. Each service boundary is an additional attack surface for injection, SSRF, and broken access control.

**MITM (Man-in-the-Middle)** -- An attack where an adversary intercepts communication between two parties, enabling eavesdropping, data modification, or credential theft. In web pentesting, proxy tools perform authorized MITM for traffic analysis.

**Mutation XSS (mXSS)** -- A class of XSS attacks that exploit browser HTML parsing quirks, where benign-looking markup is mutated by the DOM parser into executable JavaScript, bypassing sanitizers that operate on the pre-parsed string.

---

## N

**Nonce** -- A single-use random value used to prevent replay attacks and CSRF. In CSP, script nonces whitelist specific inline scripts. Predictable or reused nonces undermine their security purpose.

**NoSQL Injection** -- An injection attack targeting NoSQL databases (MongoDB, CouchDB, etc.) by manipulating query operators or JSON structures to bypass authentication, extract data, or modify records.

**Null Byte Injection** -- An attack that inserts a null character (%00) into input to truncate strings in languages or functions that treat null as a string terminator, potentially bypassing file extension checks or filters.

---

## O

**Ollama** -- A local inference engine for running open-source large language models (Mistral, Llama, Phi) on commodity hardware. In web pentesting, used to generate context-aware fuzzing payloads, classify HTTP responses, and provide natural-language triage of anomalous findings without sending data to external APIs.

**OAuth** -- An authorization framework that enables third-party applications to obtain limited access to a web service on behalf of a user. Common attack vectors include redirect URI manipulation, authorization code interception, and scope escalation.

**OIDC (OpenID Connect)** -- An identity layer built on top of OAuth 2.0 that adds authentication capabilities via ID tokens. Misconfigurations can lead to token leakage, impersonation, and account takeover.

**OOB (Out-of-Band)** -- A data exfiltration or vulnerability confirmation technique where the attacker receives responses through a separate channel (DNS lookups, HTTP callbacks) rather than the application's direct response.

**Open Redirect** -- A vulnerability where an application redirects users to an attacker-controlled URL based on unvalidated input, enabling phishing, token theft, and OAuth flow hijacking.

**Origin** -- The combination of scheme, host, and port that defines the security boundary enforced by the browser's same-origin policy. Cross-origin interactions are central to CORS, CSRF, and XSS attack scenarios.

**OWASP (Open Worldwide Application Security Project)** -- A nonprofit organization that produces standards, guides, and tools for web application security, including the OWASP Top 10 and the Web Security Testing Guide (WSTG).

---

## P

**Parameter Pollution** -- An attack that submits duplicate HTTP parameters to exploit differences in how front-end and back-end components handle them, potentially bypassing validation, WAFs, or access controls.

**Parameter Tampering** -- The manipulation of parameter values (in URLs, form fields, cookies, or headers) to alter application behavior, bypass validation, or access unauthorized data.

**Passive Scanning** -- Analyzing HTTP traffic flowing through a proxy to identify vulnerabilities without sending additional requests, reducing the risk of detection or disruption.

**Path Traversal** -- An attack that uses sequences like ../ to navigate the server's filesystem and access files outside the application's web root directory.

**Payload** -- The specific data or code delivered to exploit a vulnerability. Payloads range from simple strings that trigger error conditions to complex scripts that achieve code execution.

**Pentesting (Penetration Testing)** -- A structured security assessment that simulates real-world attacks against a web application to identify vulnerabilities, assess risk, and validate defenses.

**PKCE (Proof Key for Code Exchange)** -- An OAuth 2.0 extension that mitigates authorization code interception attacks by binding the code to a client-generated code verifier. Absence of PKCE in public clients is a testable weakness.

**PostMessage** -- A browser API for cross-origin communication between windows or iframes. Insecure PostMessage implementations that lack origin validation can lead to XSS or data theft.

**Prototype Pollution** -- A JavaScript vulnerability where an attacker modifies the prototype of a base object (Object.prototype), causing the injected properties to propagate to all objects, potentially leading to XSS, access control bypass, or RCE.

**Proxy** -- An intermediary server or tool that sits between the browser and the web application to intercept, inspect, and modify HTTP traffic. Burp Suite and OWASP ZAP are the primary proxies used in web pentesting.

---

## Q

**Query Parameter** -- A key-value pair appended to a URL after the question mark (e.g., ?id=1&sort=name), representing user input that is a primary target for injection, tampering, and access control testing.

---

## R

**Race Condition** -- A vulnerability arising when the outcome of an operation depends on the timing or sequence of concurrent requests, exploitable to bypass rate limits, duplicate transactions, or circumvent validation checks.

**Rate Limiting** -- A defensive mechanism that restricts the number of requests a client can make within a time window. Pentesters test for its absence or bypasses (header spoofing, endpoint variation, distributed requests).

**RBAC (Role-Based Access Control)** -- An authorization model where permissions are assigned to roles and users are assigned to roles. Testing involves verifying that role boundaries cannot be bypassed through parameter manipulation or forced browsing.

**Reflected XSS** -- A cross-site scripting variant where the malicious script is embedded in a request (URL, parameter) and reflected back in the server's response without persistent storage, requiring the victim to click a crafted link.

**Replay Attack** -- An attack that captures and retransmits a valid authentication token, session cookie, or request to perform unauthorized actions. Defenses include nonces, timestamps, and token binding.

**Response Splitting** -- An attack that injects headers into an HTTP response by exploiting CRLF injection, allowing the attacker to control the response body, set cookies, or poison caches.

**REST (Representational State Transfer)** -- An architectural style for web APIs that uses standard HTTP methods (GET, POST, PUT, DELETE) and is the most common API paradigm tested in web pentesting.

**RFI (Remote File Inclusion)** -- A vulnerability where the application includes and executes a file from a remote server controlled by the attacker, typically leading to remote code execution.

---

## S

**SameSite** -- A cookie attribute that controls whether the browser sends the cookie with cross-site requests. Values are Strict, Lax, and None, each offering different levels of CSRF protection.

**Sandbox** -- An isolated execution environment that restricts the capabilities of code or content. In web contexts, iframe sandboxing and browser sandboxes limit the impact of XSS and other client-side attacks.

**Seed** -- An initial input value or file provided to a fuzzer as a starting point for mutation. Good seeds are valid inputs that exercise interesting application functionality, giving the fuzzer a foundation for generating effective test cases.

**Serialization** -- The process of converting an object into a storable or transmittable format (JSON, XML, binary). The reverse process (deserialization) is where insecure deserialization vulnerabilities arise.

**Session Fixation** -- An attack where the adversary sets a known session identifier for a victim before authentication, then hijacks the session after the victim logs in with that fixed identifier.

**Session Hijacking** -- The act of stealing or predicting a valid session token to impersonate an authenticated user. Methods include XSS-based cookie theft, network sniffing, and session prediction.

**SOP (Same-Origin Policy)** -- The fundamental browser security mechanism that restricts scripts on one origin from accessing data on a different origin, forming the basis of web security boundaries.

**Source Map** -- A file that maps minified or transpiled JavaScript back to its original source code. Exposed source maps in production reveal application logic, API endpoints, and potential vulnerabilities.

**SQLi (SQL Injection)** -- An injection attack where malicious SQL statements are inserted into application queries through user input, enabling data extraction, authentication bypass, data modification, or command execution.

**SRI (Subresource Integrity)** -- A security feature that allows browsers to verify that externally hosted resources (scripts, stylesheets) have not been tampered with by checking their cryptographic hash.

**SSRF (Server-Side Request Forgery)** -- A vulnerability where an attacker can induce the server to make HTTP requests to arbitrary destinations, typically targeting internal services, cloud metadata endpoints, or other backend systems.

**SSO (Single Sign-On)** -- An authentication scheme that allows a user to authenticate once and gain access to multiple applications. SSO implementations (SAML, OAuth, OIDC) introduce unique attack vectors around token handling and trust relationships.

**SSTI (Server-Side Template Injection)** -- A vulnerability where user input is embedded into a server-side template engine (Jinja2, Twig, Freemarker) and interpreted as template code, often leading to remote code execution.

**Stored XSS** -- A cross-site scripting variant where the malicious script is permanently stored on the target server (in a database, comment field, or profile) and executed whenever other users view the affected page.

**Smart Fuzzing** -- A fuzzing strategy that uses knowledge of the target's input format, protocol grammar, or application context to generate more effective test cases than purely random mutation. Includes schema-aware API fuzzing, protocol-grammar fuzzing, and AI/LLM-augmented payload generation.

**Subdomain Takeover** -- A vulnerability where a DNS record points to an external service (cloud hosting, CDN) that is no longer in use, allowing an attacker to claim the service and serve malicious content on the subdomain.

---

## T

**Template Injection** -- See SSTI. A vulnerability class where user input is processed by a template engine, allowing code execution. Both server-side (SSTI) and client-side (CSTI) variants exist.

**Time-Based Injection** -- A blind injection technique that infers data by measuring response time differences caused by injected delay functions (e.g., SLEEP, WAITFOR DELAY, pg_sleep).

**TLS (Transport Layer Security)** -- The cryptographic protocol that provides encrypted communication over networks. Pentesters assess TLS configuration for weak cipher suites, protocol versions, and certificate issues.

**TOCTOU (Time of Check to Time of Use)** -- A race condition vulnerability where a security check and the subsequent use of the checked resource occur at different times, allowing an attacker to alter the resource between the two operations.

**Token** -- A piece of data (session ID, JWT, API key, CSRF token) used to authenticate requests, maintain state, or authorize actions. Token security is a critical area of web application testing.

**Turbo Intruder** -- A Burp Suite extension designed for sending large numbers of HTTP requests at extreme speed, commonly used for race condition exploitation, brute-force attacks, and rate limit testing.

---

## U

**Union-Based Injection** -- A SQL injection technique that uses the UNION operator to combine the results of the attacker's query with the original query, extracting data from other database tables through the application's normal response.

**Unrestricted File Upload** -- A vulnerability where the application allows users to upload files without adequate validation of file type, content, or size, potentially enabling web shell deployment or server-side code execution.

**URL Encoding** -- The process of converting characters into a percent-encoded format (e.g., %20 for space, %3C for <) for safe transmission in URLs. Double encoding and alternative encoding schemes are common filter bypass techniques.

---

## V

**Verb Tampering** -- An attack that sends HTTP requests using unexpected methods (PUT, DELETE, PATCH, TRACE) to bypass access controls or WAF rules that only filter specific methods like GET and POST.

**Virtual Host** -- A web server configuration that serves multiple websites or applications from a single IP address based on the Host header. Virtual host enumeration can reveal hidden applications and development environments.

**Vulnerability** -- A weakness in a web application's design, implementation, or configuration that can be exploited to compromise confidentiality, integrity, or availability.

---

## W

**WAF (Web Application Firewall)** -- A security appliance or service that filters, monitors, and blocks malicious HTTP traffic to and from a web application. WAF bypass is a core skill in web pentesting.

**Web Shell** -- A malicious script (PHP, ASP, JSP) uploaded to a web server that provides remote command execution through a browser interface, serving as a persistent backdoor after initial exploitation.

**WebSocket** -- A protocol providing full-duplex communication over a single TCP connection, initiated by an HTTP upgrade handshake. WebSocket connections require testing for injection, authentication, authorization, and cross-site hijacking.

**Wordlist** -- A file containing candidate values (passwords, directories, parameters, subdomains) used in brute-force and fuzzing attacks. Quality and relevance of wordlists significantly impact testing effectiveness.

**WSTG (Web Security Testing Guide)** -- The OWASP Web Security Testing Guide, a comprehensive methodology document that provides a framework and detailed test cases for web application security assessments.

---

## X

**X-Frame-Options** -- An HTTP response header that controls whether a browser is allowed to render a page inside a frame, iframe, or object, serving as a defense against clickjacking attacks.

**XPath Injection** -- An injection attack against applications that construct XPath queries from user input to query XML data, potentially enabling authentication bypass or data extraction.

**XSS (Cross-Site Scripting)** -- A vulnerability where an attacker injects malicious scripts into web pages viewed by other users. Variants include reflected, stored, and DOM-based XSS, enabling session hijacking, defacement, and credential theft.

**XXE (XML External Entity)** -- A vulnerability in XML parsers that process external entity references, allowing an attacker to read server-side files, perform SSRF, or cause denial of service.

---

## Y

**YARA (web context)** -- A pattern-matching tool originally designed for malware classification, used in web pentesting to write rules that identify web shells, malicious uploads, or known exploit patterns in web application files and traffic.

---

## Z

**Zero-Day** -- A previously unknown vulnerability with no available patch or public advisory. Zero-day exploits against web applications target undisclosed flaws in frameworks, libraries, or custom code.

**Zone Transfer** -- A DNS mechanism (AXFR) that replicates DNS records between servers. Misconfigured zone transfers reveal an organization's full subdomain inventory, significantly expanding the web application attack surface.
