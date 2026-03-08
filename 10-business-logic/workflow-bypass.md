# Workflow Bypass Testing

> **OWASP Mapping:** WSTG-BUSL-07 — Test Defenses Against Application Misuse
> **OWASP Top 10:** A04:2021 — Insecure Design
> **CWE:** CWE-841 — Improper Enforcement of Behavioral Workflow
> **Detection Risk:** Low
> **Impact Risk:** High

---

## Strategic Overview

Multi-step workflows are a fundamental pattern in web applications: user registration, checkout processes, approval chains, identity verification, and onboarding flows all require users to complete a series of steps in a defined order. Workflow bypass vulnerabilities occur when the server fails to enforce step ordering, allowing an attacker to skip mandatory steps, perform steps out of sequence, or directly access endpoints that should only be reachable after completing prerequisites.

These vulnerabilities are common because developers often implement workflow sequencing through client-side navigation (JavaScript redirects, wizard-style UIs) rather than server-side state enforcement. The UI may guide users through steps 1-2-3-4, but if the server processes each step independently without verifying that prior steps were completed, an attacker can jump directly to step 4.

The impact varies by workflow: skipping email verification is moderate; skipping payment in a checkout flow is critical; bypassing KYC in a financial application may have regulatory consequences beyond the technical impact.

---

## Technical Deep-Dive

### Multi-Step Process Analysis

Before testing, map the complete workflow by walking through it normally:

```
Registration workflow example:
  Step 1: POST /api/register          (submit email, password)
  Step 2: GET  /verify-email?token=X  (click verification link)
  Step 3: POST /api/profile           (complete profile details)
  Step 4: POST /api/accept-terms      (accept terms of service)
  Step 5: GET  /dashboard             (access granted)
```

Document for each step:
- What parameters are submitted
- What cookies or tokens change
- What server-side state is modified
- What response indicates success vs. failure
- Whether any step-tracking parameter exists (step=3, workflow_state=profile)

### Step Skipping

The most straightforward test: attempt to access a later step without completing earlier ones.

**Direct endpoint access:**
```http
# Skip steps 1-4, go directly to dashboard
GET /dashboard HTTP/1.1
Cookie: session=new_session_cookie
```

**API-level skip:**
```http
# Skip email verification, go directly to profile completion
POST /api/profile HTTP/1.1
Content-Type: application/json

{"first_name": "Test", "last_name": "User", "phone": "+1234567890"}
```

**Testing methodology:**
1. Register a new account and stop at step 1
2. Try accessing step 3 directly -- does it work?
3. Try accessing step 5 (final) -- does it redirect back to the current step?
4. Try submitting step 3's POST data without having completed step 2
5. Check if the session tracks workflow progress or if each endpoint is independently accessible

### Step Order Manipulation

Some workflows allow all steps to be completed but don't enforce ordering:

```
Checkout workflow:
  Expected: Cart --> Shipping --> Payment --> Confirm
  Test: Cart --> Payment --> Shipping --> Confirm
  Test: Cart --> Confirm (skip Shipping and Payment)
  Test: Confirm --> Cart --> Payment (reverse order)
```

**State token manipulation:**
```http
POST /checkout/step3 HTTP/1.1

step=3&workflow_token=abc123&payment_method=credit_card

# Modify to:
step=4&workflow_token=abc123&payment_method=credit_card
```

If the server uses a client-supplied step indicator to determine workflow position, modify it to advance beyond the current position.

### State Parameter Manipulation

Applications may track workflow state in various locations:

**URL parameters:**
```
/onboarding?step=2&status=pending
# Modify to:
/onboarding?step=5&status=complete
```

**Hidden form fields:**
```html
<input type="hidden" name="workflow_state" value="awaiting_verification">
<!-- Modify to: -->
<input type="hidden" name="workflow_state" value="verified">
```

**Cookies:**
```
Cookie: onboarding_step=2; verification_status=pending
# Modify to:
Cookie: onboarding_step=5; verification_status=complete
```

**JWT claims:**
If workflow state is stored in a JWT, attempt to modify the claims. If the token uses weak signing (none algorithm, weak secret), state manipulation becomes trivial:
```json
{
  "user_id": 1234,
  "workflow": "checkout",
  "current_step": 4,
  "steps_completed": [1, 2, 3, 4]
}
```

### Forced Browsing to Workflow Endpoints

Discover hidden workflow endpoints that may not be linked in the UI:

```
# Common endpoint patterns:
/api/workflow/approve
/api/workflow/complete
/api/workflow/finalize
/admin/approve/{id}
/internal/verify/{token}
/api/skip-verification
/debug/set-status
```

Use directory wordlists targeted at workflow terminology:
```
approve, reject, complete, finalize, skip, bypass, override,
verify, confirm, submit, process, advance, reset, restart
```

### Approval Process Bypass

**Self-approval:**
```http
# Employee submits request
POST /api/requests HTTP/1.1
Authorization: Bearer employee_token
{"type": "expense", "amount": 5000}

# Response: {"request_id": 789, "status": "pending_approval"}

# Employee attempts to approve their own request
POST /api/requests/789/approve HTTP/1.1
Authorization: Bearer employee_token
{"approved": true}
```

Test whether the application checks that the approver is different from the requester.

**Manager role skip:**
```http
# Find the approval endpoint from observing a manager's session
POST /api/requests/789/approve HTTP/1.1
Authorization: Bearer employee_token

# Does it check the user's role, or just the endpoint?
```

**Approval chain truncation:**
```
Required: Employee --> Manager --> Director --> Finance
Test: Employee --> Finance (skip intermediate approvers)
Test: Employee --> Manager --> complete (skip Director and Finance)
```

**State manipulation in approvals:**
```http
PUT /api/requests/789 HTTP/1.1
{"status": "approved", "approved_by": "manager@company.com"}
```

### Email Verification Bypass

**Method 1: Access protected features without verifying**
```
1. Register with email
2. Do NOT click verification link
3. Attempt to access features that require verified email
4. Check if the application enforces verification at every protected endpoint
```

**Method 2: Manipulate verification status**
```http
PUT /api/profile HTTP/1.1
{"email_verified": true}
```

**Method 3: Predict or brute-force verification tokens**
```
If: /verify?token=a1b2c3d4
Test: Is the token sequential, timestamp-based, or short enough to brute-force?
```

**Method 4: Reuse verification tokens**
```
1. Register with attacker@evil.com, receive verification link
2. Change email to victim@target.com (without re-verification)
3. Click the original verification link
4. Is victim@target.com now marked as verified?
```

### KYC/Identity Verification Bypass

**Document upload bypass:**
```http
POST /api/kyc/upload HTTP/1.1
Content-Type: multipart/form-data

# Upload a blank image or previously accepted document
# Check if automated verification passes without human review
```

**Status manipulation:**
```http
PUT /api/kyc/status HTTP/1.1
{"verification_level": "tier3", "kyc_complete": true}
```

**Workflow state skip:**
```
1. Initiate KYC process
2. Skip document upload step
3. Attempt to reach "verified" status via direct API call
4. Access features gated behind KYC completion
```

### Two-Phase Commit Manipulation

Applications that use two-phase commits (prepare, then commit) may be vulnerable to:

**Commit without prepare:**
```http
# Skip the preparation/validation phase
POST /api/transaction/commit HTTP/1.1
{"transaction_id": "new_txn", "amount": 1000}
```

**Prepare, modify, then commit:**
```http
# Phase 1: Prepare transaction
POST /api/transaction/prepare HTTP/1.1
{"amount": 10.00}
# Response: {"txn_id": "abc123", "status": "prepared"}

# Phase 2: Commit with different amount
POST /api/transaction/commit HTTP/1.1
{"txn_id": "abc123", "amount": 1000.00}
```

**Double commit:**
```http
POST /api/transaction/commit HTTP/1.1
{"txn_id": "abc123"}

# Immediately replay
POST /api/transaction/commit HTTP/1.1
{"txn_id": "abc123"}
```

### Advanced Techniques

**Parallel workflow instances:**
```
1. Start workflow instance A (legitimate flow)
2. Start workflow instance B (skipping steps)
3. Use state tokens from instance A in instance B
4. Complete instance B using A's validated state
```

**Workflow reset exploitation:**
```
1. Complete steps 1-3 of a 5-step process
2. Trigger a workflow reset (e.g., change a key field)
3. Check if completed steps must be redone or if the reset is partial
4. A partial reset might clear step 3 but leave steps 1-2 validated
```

**Browser tab manipulation:**
```
1. Open step 1 in tab A
2. Open step 3 in tab B
3. Complete step 1 in tab A
4. Does tab B now work because the session advanced?
5. Can you interact with multiple steps simultaneously?
```

### Burp Suite Techniques

**HTTP History for Workflow Mapping:**
1. Clear Burp history
2. Walk through the entire workflow normally
3. Review the sequential list of requests
4. Identify state-carrying parameters (cookies, headers, POST fields)
5. Note which endpoints are GET vs. POST (GET endpoints are easier to test for forced browsing)
6. Create a site map annotation documenting the workflow sequence

**Repeater for Step Replay:**
1. Send each workflow step to a separate Repeater tab
2. Label tabs: "Step 1 - Register", "Step 2 - Verify", etc.
3. Start a new session (fresh cookies)
4. Replay step 3 without replaying steps 1-2
5. If step 3 returns a success response, the workflow lacks server-side sequencing
6. Try replaying steps in reverse order to identify which validations exist

**Match and Replace for Automated State Manipulation:**
Configure Burp's match-and-replace rules to automatically modify workflow state:
```
Match: workflow_step=2
Replace: workflow_step=5

Match: status=pending
Replace: status=approved
```

This automatically applies state modifications to every request, useful when browsing the application normally.

---

## Detection & Mitigation Awareness

**Detection indicators:**
- Requests arriving at workflow endpoints out of expected sequence
- Successful access to post-completion resources without corresponding prerequisite requests
- Session state transitions that skip intermediate states
- Multiple workflow instances for the same user in rapid succession

**Common defenses:**
- Server-side state machine that tracks and enforces step progression per session
- Cryptographic tokens binding each step to the completion of prior steps (chained HMACs)
- Database-level workflow status that is checked before processing each step
- Timeout-based step invalidation preventing long-delay manipulation

---

## Cross-References

- [Logic Flaw Methodology](logic-flaw-methodology.md) -- systematic approach to identifying workflow assumptions
- [MFA Bypass](../04-authentication-attacks/mfa-bypass.md) -- bypassing authentication workflow steps
- [Payment Manipulation](payment-manipulation.md) -- bypassing payment steps in checkout workflows
- [Race Conditions](../08-server-side-attacks/race-conditions.md) -- timing attacks on workflow state transitions

---

## References

- OWASP WSTG: WSTG-BUSL-07 Test Defenses Against Application Misuse
- CWE-841: Improper Enforcement of Behavioral Workflow
- OWASP Testing Guide v4.2: Testing for Process Timing
- PortSwigger Web Security Academy: Business Logic Vulnerabilities
- "The Web Application Hacker's Handbook" -- Chapter 11: Attacking Application Logic
