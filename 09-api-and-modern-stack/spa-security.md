# Single-Page Application (SPA) Security

> **OWASP Mapping:** WSTG-CLNT-01 — Testing for DOM-Based Cross-Site Scripting
> **OWASP Top 10:** A01:2021 — Broken Access Control
> **CWE:** CWE-285
> **Detection Risk:** Low
> **Impact Risk:** Medium

---

## Strategic Overview

Single-Page Applications (SPAs) built with React, Angular, Vue, Svelte, and similar frameworks dominate modern web development. SPAs shift rendering and routing logic to the client, communicating with backend APIs via asynchronous HTTP requests. This architectural pattern creates a distinct security landscape — the "thick client" model means substantial application logic, including access control decisions, runs in the browser where it is fully controllable by the attacker.

For penetration testers, SPAs require a dual focus: analyzing the client-side code for secrets, logic flaws, and dangerous patterns, while simultaneously testing the backend API that the SPA consumes. The UI may present a restricted view, but the underlying API is the true security boundary. Every client-side access control check must be mirrored server-side, and this is frequently where applications fail.

## Technical Deep-Dive

### SPA Architecture Security Implications

**Client-side routing:**
SPAs use JavaScript-based routing (React Router, Vue Router, Angular Router) instead of server-side URL handling. This means:
- Route guards exist only in JavaScript and can be bypassed
- Direct URL access may load components that the UI would normally hide
- Browser history and navigation are controlled by the application, not the server

**State management:**
Applications using Redux, Vuex, NgRx, or similar stores maintain application state in the browser. This state often includes:
- User roles and permissions
- Feature flags
- API response caches containing other users' data
- Temporary authentication tokens

All state is accessible via browser DevTools and can be modified at runtime.

### Client-Side Access Control Bypass

**Route guard bypass:**

React Router example of a client-side guard:
```jsx
// This is purely cosmetic — it does NOT enforce security
const AdminRoute = ({ component: Component, ...rest }) => {
  const { user } = useAuth();
  return user.role === 'admin'
    ? <Component {...rest} />
    : <Redirect to="/unauthorized" />;
};
```

**Bypass techniques:**

1. **Direct API calls:** Ignore the frontend entirely and call the admin API endpoints directly using Burp or curl.

2. **JavaScript console manipulation:**
```javascript
// Modify the auth context in DevTools
// React: find the component in React DevTools, modify state
// Or override the auth hook
window.__AUTH_OVERRIDE__ = { role: 'admin', permissions: ['*'] };
```

3. **Local storage manipulation:**
```javascript
// If roles are stored in localStorage
localStorage.setItem('user', JSON.stringify({
  id: 1001,
  name: "John",
  role: "admin",
  permissions: ["read", "write", "delete", "admin"]
}));
// Reload the page — route guards may read from localStorage
```

4. **URL direct navigation:**
```
# Navigate directly to admin routes
https://target.com/#/admin/dashboard
https://target.com/admin/users
https://target.com/internal/settings
```

5. **Disabling JavaScript checks:**
Use Burp's response modification to alter JavaScript before it reaches the browser, removing route guard logic.

### API Dependency Analysis

The SPA is a thin client over the API. The real test is whether the API enforces authorization independently.

**Methodology:**
1. Use the SPA normally as a low-privilege user, capturing all API calls in Burp
2. Identify API endpoints that the SPA calls for admin/privileged features
3. Attempt to call those endpoints directly with low-privilege credentials
4. Compare the API's behavior with and without the SPA's client-side checks

**Common findings:**
- API returns full data objects but the SPA only displays permitted fields
- API accepts admin operations but the SPA hides the UI buttons
- API rate limiting is implemented in the SPA but not server-side
- Pagination limits enforced in the UI but not in the API (`?limit=10000`)

### Token Storage Analysis

Where the SPA stores authentication tokens determines the attack surface.

**localStorage:**
```javascript
// Accessible by any JavaScript on the same origin
localStorage.getItem('auth_token');
```
- Vulnerable to XSS — any script execution steals the token
- Persists across browser sessions (survives tab close)
- Not sent automatically with requests (requires explicit header)
- Not vulnerable to CSRF

**sessionStorage:**
```javascript
// Similar to localStorage but scoped to the tab
sessionStorage.getItem('auth_token');
```
- Still vulnerable to XSS
- Does not persist across tabs or sessions
- Slightly reduced exposure window

**Cookies (httpOnly, secure, sameSite):**
```
Set-Cookie: session=abc123; HttpOnly; Secure; SameSite=Strict; Path=/
```
- HttpOnly prevents JavaScript access (XSS cannot steal the token directly)
- Sent automatically with requests (CSRF risk if SameSite is not set)
- Best security properties when properly configured

**In-memory (JavaScript variable):**
```javascript
// Token stored only in application state
let token = null;
function setToken(t) { token = t; }
function getToken() { return token; }
```
- Lost on page refresh (requires re-authentication or refresh token flow)
- Not directly accessible via XSS without hooking the specific variable
- Most secure option but impacts user experience

**Assessment checklist:**
- Where is the access token stored? (DevTools > Application > Storage)
- Where is the refresh token stored?
- Are tokens cleared on logout?
- Do tokens have appropriate expiration times?
- Is there a token refresh mechanism? Can it be abused?

### Source Code Analysis

SPA bundles contain compiled JavaScript that can reveal sensitive information.

**Source map discovery:**
```
# Check for source maps
https://target.com/static/js/main.js.map
https://target.com/static/js/main.chunk.js.map
https://target.com/static/js/vendor.chunk.js.map

# Common source map locations
/assets/app.js.map
/dist/bundle.js.map
/_next/static/chunks/*.map       # Next.js
/.nuxt/dist/client/*.js.map      # Nuxt.js
```

If source maps are available, the original unminified source code (including comments, variable names, and file structure) is fully recoverable.

**JavaScript bundle analysis:**
```bash
# Download and beautify the main bundle
curl -o bundle.js https://target.com/static/js/main.js
js-beautify bundle.js > bundle-pretty.js

# Search for secrets
grep -iE "(api_key|apikey|secret|password|token|aws_|private_key)" bundle-pretty.js
grep -iE "(https?://[a-zA-Z0-9.-]+/api)" bundle-pretty.js

# Using browser DevTools
# Sources tab > search across all loaded scripts (Ctrl+Shift+F)
```

### Client-Side Secret Exposure

**Common secrets found in SPA bundles:**
```javascript
// API keys (frontend keys may have excessive permissions)
const API_KEY = "AIzaSyB...";
const STRIPE_KEY = "sk_live_...";      // Should be pk_live_ for frontend
const ALGOLIA_ADMIN_KEY = "abc123..."; // Admin key, not search-only key

// Internal URLs
const ADMIN_API = "https://internal-admin.target.com/api";
const STAGING_URL = "https://staging.target.com";
const GRAPHQL_ENDPOINT = "https://api.target.com/graphql/admin";

// Debug/feature flags
const DEBUG_MODE = process.env.NODE_ENV !== 'production';
const ENABLE_ADMIN_PANEL = true;
const FEATURE_FLAGS = { newPaymentSystem: true, betaAPI: true };

// Firebase/cloud configuration (may include database URLs with open rules)
const firebaseConfig = {
  apiKey: "AIza...",
  databaseURL: "https://target-prod.firebaseio.com",
  storageBucket: "target-prod.appspot.com"
};
```

**Scanning tools:**
- `trufflehog` — scans for high-entropy strings and known secret patterns
- `gitleaks` — can scan JavaScript bundles
- Manual regex searches for common API key patterns

### Framework-Specific Issues

**React:**
```jsx
// dangerouslySetInnerHTML — direct DOM XSS vector
<div dangerouslySetInnerHTML={{__html: userInput}} />

// Unsafe href with javascript: protocol
<a href={userControlledUrl}>Click here</a>
// If userControlledUrl = "javascript:alert(1)"

// Server-side rendering (SSR) with Next.js — getServerSideProps
// may expose internal data in __NEXT_DATA__ script tag
// Check: view-source: for __NEXT_DATA__ JSON
```

**Angular:**
```typescript
// bypassSecurityTrustHtml — explicitly disables Angular's sanitizer
this.sanitizer.bypassSecurityTrustHtml(userInput);

// bypassSecurityTrustUrl
this.sanitizer.bypassSecurityTrustUrl(userInput);

// Template injection (if using server-side rendering)
// Angular expressions in user content: {{constructor.constructor('alert(1)')()}}
```

**Vue:**
```html
<!-- v-html directive — renders raw HTML, XSS vector -->
<div v-html="userInput"></div>

<!-- Dynamic component rendering with user input -->
<component :is="userControlledComponent"></component>

<!-- URL binding without sanitization -->
<a :href="userUrl">Link</a>
```

### Service Worker Security

Service workers can intercept and modify all network requests, cache responses, and run background tasks.

**Assessment points:**
```
# Check for registered service workers
# DevTools > Application > Service Workers

# Examine service worker source code
https://target.com/sw.js
https://target.com/service-worker.js
```

**Security concerns:**
- Service workers can cache sensitive data that persists after logout
- Cached API responses may contain stale authorization data
- Service workers from third-party libraries may have vulnerabilities
- A service worker XSS can intercept all application traffic persistently
- Service workers survive page navigation within the scope

### Burp Suite with SPAs

SPAs communicate via HTTP APIs, so Burp captures all backend traffic normally.

**Effective SPA testing in Burp:**
1. **Target Sitemap:** Navigate the full application to populate the sitemap with all API endpoints
2. **Filter by MIME type:** Focus on JSON/API responses rather than static assets
3. **Compare responses:** Use Comparer to diff API responses between user roles
4. **Automated scanning:** Burp Scanner works on the API calls captured during crawling
5. **Response modification:** Modify API responses to see if the SPA exposes hidden UI

**Hidden functionality discovery:**
- Search JavaScript for API URLs not triggered during normal navigation
- Check for commented-out routes in the SPA router configuration
- Look for feature flag endpoints that enable admin functionality
- Examine webpack chunk names for hints about hidden features

## Detection & Mitigation Awareness

**What defenders monitor:**
- Direct API calls without corresponding SPA page navigation
- Requests to admin API endpoints from non-admin sessions
- Source map access in production
- Unusual patterns in client-side storage access
- API calls to undocumented or internal endpoints

**Evasion considerations:**
- API testing through the SPA mimics legitimate user behavior
- Modify requests in Burp rather than using curl/Postman for more realistic traffic
- Include standard SPA headers (X-Requested-With, Accept: application/json)
- Maintain realistic request timing between API calls

**Common SPA security controls:**
- Content Security Policy (CSP) restricting inline scripts and eval
- Subresource Integrity (SRI) for third-party scripts
- Source maps removed from production builds
- HttpOnly cookies for session management
- Server-side authorization enforcement independent of client
- API rate limiting and abuse detection
- Secure headers: X-Content-Type-Options, X-Frame-Options, Referrer-Policy

## Cross-References

- [JavaScript Analysis](../02-reconnaissance/javascript-analysis.md) — Detailed JavaScript reverse engineering
- [DOM-Based XSS](../07-client-side-attacks/xss-dom.md) — SPA-specific XSS vectors
- [REST API Testing](rest-api-testing.md) — Backend API testing for SPAs

## References

- OWASP Testing Guide — WSTG-CLNT-01
- OWASP Single Page Application Security Cheat Sheet
- PortSwigger Web Security Academy — DOM-Based Vulnerabilities
- React Security Best Practices (reactjs.org)
- Angular Security Guide (angular.io/guide/security)
- "The Tangled Web" by Michal Zalewski (relevant browser security model)
