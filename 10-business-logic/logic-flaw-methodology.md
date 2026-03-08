# Logic Flaw Testing Methodology

> **OWASP Mapping:** WSTG-BUSL-01 — Test Business Logic Data Validation
> **OWASP Top 10:** A04:2021 — Insecure Design
> **CWE:** CWE-840 — Business Logic Errors
> **Detection Risk:** Low
> **Impact Risk:** High

---

## Strategic Overview

Business logic flaws represent a class of vulnerability that automated scanners fundamentally cannot detect. While a SQL injection follows predictable patterns -- malformed input producing error-based output -- logic flaws arise from the gap between what a developer intended and what the application actually permits. No signature or heuristic can capture the statement "users should not be able to approve their own expense reports" because that rule exists only in business requirements, not in code patterns.

Logic flaws are among the most impactful vulnerabilities in production applications precisely because they are so difficult to find. They bypass every technical security control because they operate within the bounds of legitimate application functionality. The application does exactly what it was programmed to do -- the problem is that nobody programmed it to enforce the right constraints.

The core challenge is that logic testing requires understanding what the application is supposed to do, not just what it does. This demands a methodology that treats business process documentation as attack surface documentation.

---

## Technical Deep-Dive

### Why Automated Scanners Fail

Automated scanners operate by sending malformed input and observing anomalous responses. Logic flaws involve sending perfectly well-formed input in an unexpected sequence or context. Consider an insurance application that calculates premiums based on user-supplied data: submitting age=25 when you are actually 65 is syntactically valid input. No scanner can detect that the business rule "verify age against identity documents" is not enforced server-side.

Scanners lack three things that logic testing requires:

1. **Business context** -- understanding what the application is supposed to do
2. **Stateful reasoning** -- tracking how multi-step processes should flow
3. **Semantic understanding** -- knowing that $0.01 is a valid price but not a valid laptop price

### Systematic Methodology

#### Phase 1: Understand the Application

Before testing a single request, build a mental model of the application's business processes:

- Read all available documentation: user guides, API docs, help pages, terms of service
- Walk through every workflow as a legitimate user, documenting each step
- Identify all user roles and their intended permissions
- Map data flows: where does user input influence business decisions?
- Note all places where the application makes assumptions about user behavior

Create a process flow diagram for each major workflow. Include decision points, validation steps, and state transitions.

#### Phase 2: Document Assumptions

Every application makes implicit assumptions. Enumerate them explicitly:

- **Ordering assumptions**: "Users will complete step 1 before step 2"
- **Value assumptions**: "Quantity will always be positive"
- **Role assumptions**: "Only managers access the approval endpoint"
- **Timing assumptions**: "The session token is checked before processing"
- **Source assumptions**: "This data comes from our trusted internal API"

Each assumption is a potential test case. The goal is to systematically violate every assumption and observe the result.

#### Phase 3: Question Trust Relationships

Map where the application trusts data implicitly:

```
Client-side calculations --> Server accepts without re-validation?
Hidden form fields --> Server treats as authoritative?
Cookie values --> Used in business decisions?
Referrer headers --> Used for access control?
Sequential IDs --> Predictable and enumerable?
API responses from partner services --> Trusted without validation?
```

For each trust relationship, ask: "What happens if this trusted value is manipulated?"

#### Phase 4: Test Boundaries

Business rules have boundaries. A discount might apply for orders over $100. Test:

- Exactly at the boundary ($100.00)
- Just below ($99.99)
- Just above ($100.01)
- At zero ($0.00)
- Negative values (-$1.00)
- Extremely large values ($999,999,999.99)
- Non-numeric values where numbers are expected
- Values with excessive decimal places ($100.001)

#### Phase 5: State Machine Analysis

Model the application's expected state transitions and compare them to actual behavior:

```
Expected workflow:
  [Browse] --> [Add to Cart] --> [Enter Shipping] --> [Enter Payment] --> [Confirm] --> [Complete]

Test actual transitions:
  [Browse] --> [Complete]  (skip all intermediate steps)
  [Enter Payment] --> [Add to Cart]  (reverse order)
  [Confirm] --> [Enter Payment] --> [Confirm]  (replay with different payment)
  [Complete] --> [Complete]  (replay final step)
```

For each unexpected transition, document whether the server:
- Rejects it with an appropriate error
- Silently ignores it
- Processes it (vulnerability)

### Negative Scenario Testing

Negative scenarios test what happens when expected conditions are not met:

| Expected Condition | Negative Test |
|---|---|
| User completes CAPTCHA | Submit form without CAPTCHA token |
| Email is verified | Access features before clicking verification link |
| Payment is processed | Access post-payment resources without paying |
| Admin approves request | Access approved-state resources without approval |
| File passes virus scan | Access file before scan completes |
| User agrees to terms | Submit without terms acceptance flag |

### Multi-Role Logic Testing

Operations that are valid for one role may be exploitable when performed by another:

```
Scenario: Employee submits expense report, manager approves it.

Test cases:
1. Can an employee approve their own report? (self-approval)
2. Can a manager submit AND approve? (separation of duties violation)
3. Can a terminated employee's pending report still be approved?
4. Can a manager approve a report for a different department?
5. Can an employee modify a report after submission but before approval?
6. Can role changes during an active workflow bypass controls?
```

### Using Process Documentation as Attack Guidance

User stories and acceptance criteria are goldmines for logic testing:

```
User Story: "As a customer, I can apply one coupon per order."

Derived test cases:
- Apply two coupons in rapid succession (race condition)
- Apply coupon, remove it, apply a different coupon, then re-add the first
- Apply coupon via API while the web UI shows no coupon field
- Apply coupon to individual items, then to the whole order
- Transfer a coupon between sessions/accounts
- Apply an expired coupon by replaying the original request
```

### Data Flow Integrity Testing

Trace every piece of user-controlled data through the application and ask whether it influences a business decision without adequate validation:

```
Registration flow data integrity test:

1. User selects "Free" plan on pricing page
2. POST /api/register includes plan_id=1
3. Does the server verify plan_id=1 corresponds to "Free"?
4. What happens if plan_id=3 (Enterprise) is submitted?
5. Is the plan assignment checked again at provisioning time?
6. Can the plan be changed between registration and first login?
```

Map these data influence paths:

| User Input | Business Decision | Validation Point |
|---|---|---|
| Shipping address | Tax calculation | Is tax recalculated server-side? |
| Date of birth | Age-restricted content | Is DOB verified against ID? |
| Employment status | Loan eligibility | Is status cross-referenced? |
| Referral code | Bonus credit | Is the referral relationship validated? |
| Subscription tier | Feature access | Is the tier checked at each feature gate? |

### Timing and Sequencing Attacks

Some logic flaws are only exploitable within specific time windows:

**Race condition in balance checks:**
```python
import threading
import requests

def transfer(session, amount):
    session.post("https://bank.example.com/api/transfer", json={
        "to_account": "attacker",
        "amount": amount
    })

# Account balance: $1,000
# Send 5 simultaneous transfers of $500
session = requests.Session()
session.cookies.set("token", "valid_session")

threads = [threading.Thread(target=transfer, args=(session, 500)) for _ in range(5)]
for t in threads:
    t.start()
for t in threads:
    t.join()

# If the balance check is not atomic, multiple transfers may succeed
```

**Expiry window exploitation:**
```
1. Request a time-limited resource (e.g., a 24-hour trial)
2. Modify the client-side timestamp or timezone
3. Does the server independently track expiration?
4. Can you request a new trial before the old one expires?
5. What happens if you change the system clock between requests?
```

**Post-condition check delays:**
```
1. Submit an order
2. Immediately modify the order before the payment gateway confirms
3. Does the application lock the order during payment processing?
4. Can items be added after the total is calculated but before it is charged?
```

### Privilege Boundary Testing

Test operations at the boundary between privilege levels:

```
Scenario: Application has Free, Pro, and Enterprise tiers.

Test matrix:
1. Free user accesses Pro-only API endpoint
2. Free user submits Pro feature parameters in a Free-tier request
3. Pro user accesses Enterprise admin panel
4. Downgraded user (Enterprise -> Free) retains Enterprise data access
5. Trial user accesses paid features after trial expiration
6. User with revoked permissions still has cached access tokens
```

**Horizontal privilege testing across organizational boundaries:**
```
1. User A belongs to Organization 1
2. User B belongs to Organization 2
3. Can User A access Organization 2's resources by changing org_id?
4. Can User A invite themselves to Organization 2?
5. Can User A access shared resources scoped to Organization 2?
6. Do API responses leak data from other organizations?
```

### Real-World Case Studies

**Case 1: E-commerce Price Override**
An online retailer allowed users to submit a "custom quote request." The quote workflow stored the quoted price in a session variable. By initiating a quote for a $10 item, then navigating to a $5,000 item, the quoted price of $10 was applied to the expensive item. The application assumed users would only check out from within the quote workflow.

**Case 2: Banking Transfer Logic**
A bank's transfer function validated that the source account had sufficient funds, then processed the transfer. By submitting two simultaneous transfers that each individually passed the balance check, a user could transfer more than their available balance. The check-then-act pattern without locking created a TOCTOU vulnerability.

**Case 3: Insurance Premium Manipulation**
An insurance portal calculated premiums client-side using JavaScript, then submitted the calculated premium to the server. The server validated the input format (numeric, two decimal places) but never recalculated the premium. Attackers could modify the premium to any value.

**Case 4: SaaS Feature Gate Bypass**
A SaaS platform checked subscription tier when rendering the UI but not when processing API requests. Free-tier users who discovered the API endpoints (through JavaScript source maps) could use enterprise features by calling the API directly. The application enforced feature gates at the presentation layer but not the business logic layer.

**Case 5: Voting/Rating Manipulation**
A product review platform allowed one review per purchase. The check was implemented as "has this user_id reviewed this product_id?" An attacker purchased the same product twice (or used two accounts) to submit contradictory reviews, manipulating the aggregate rating. The business rule "one review per customer per product" was enforced per purchase, not per customer.

**Case 6: Referral Program Abuse**
A fintech application offered $50 for each referred user who completed identity verification. The referral was tracked by a code in the registration URL. The verification step checked government ID but did not cross-reference against existing accounts. An attacker created multiple accounts with the same identity documents, each using their referral code, earning $50 per fraudulent account.

### Burp Suite Techniques

**Repeater for Multi-Step Workflows:**
1. Walk through the entire workflow normally, capturing all requests in HTTP history
2. Send each step's request to Repeater in separate tabs, labeled sequentially
3. Test step-skipping by replaying step 3 directly without replaying steps 1-2
4. Test parameter manipulation by modifying state tokens between steps
5. Test step replay by repeating a completed step with modified values

**HTTP History for Flow Analysis:**
1. Clear HTTP history before starting a workflow
2. Complete the workflow as intended
3. Review the full request sequence to identify:
   - Which parameters carry state between steps
   - Which cookies or tokens change at each step
   - Whether the server validates the sequence or only individual requests
   - Hidden API calls made by JavaScript during the workflow

**Comparer for Differential Analysis:**
1. Complete a workflow normally and save the final response
2. Complete the same workflow with a manipulated step and save that response
3. Use Comparer to diff the two responses
4. Differences reveal which server-side checks were bypassed or which data changed

**Logger++ Extension for State Tracking:**
1. Install Logger++ from the BApp Store
2. Configure column filters to highlight state-related parameters
3. Walk through the workflow and observe how state tokens evolve
4. Identify which parameters are server-generated vs. client-echoed
5. Server-generated tokens that change at each step indicate server-side state tracking
6. Client-echoed values that remain static suggest client-side state management (more vulnerable)

**Session Handling Rules for Multi-Role Testing:**
1. Configure multiple session handling rules, each authenticated as a different role
2. Use the "Run a macro" action to automatically re-authenticate when testing
3. Send the same sequence of requests under each role
4. Compare which operations succeed under which roles
5. Operations that succeed under an unexpected role indicate missing authorization checks

### Checklist: Logic Flaw Testing Quick Reference

Use this checklist during every engagement to ensure systematic coverage:

```
[ ] Mapped all user roles and their intended permissions
[ ] Documented all multi-step workflows with expected sequencing
[ ] Identified all client-controlled values that influence business decisions
[ ] Tested negative quantities, zero values, and negative prices
[ ] Tested step-skipping in every multi-step workflow
[ ] Tested self-approval and separation-of-duties violations
[ ] Tested boundary values for all business rules
[ ] Verified server-side recalculation of all financial values
[ ] Tested race conditions on balance-affecting operations
[ ] Checked feature gate enforcement at API level, not just UI level
[ ] Tested horizontal access across organizational boundaries
[ ] Verified time-limited resources enforce expiry server-side
[ ] Tested coupon/discount stacking and reuse
[ ] Reviewed all hidden form fields and client-side state tokens
[ ] Tested data integrity across multi-step data flows
```

---

## Detection & Mitigation Awareness

Logic flaw exploitation is inherently difficult to detect because all requests are syntactically valid. Detection approaches include:

- **Workflow sequence monitoring**: Alert on requests that arrive out of expected order
- **Business rule validation logging**: Log every business rule evaluation and its result
- **Anomaly detection on business metrics**: Unusual order values, approval patterns, or conversion rates
- **Session state integrity checks**: Server-side tracking of workflow progress, rejecting out-of-sequence requests

Developers mitigate logic flaws through:
- Server-side enforcement of all business rules (never trust client-side validation)
- State machine implementations that explicitly define valid transitions
- Separation of duties enforced at the code level, not just the UI level
- Invariant checking: assert business rules at every state transition
- Atomic operations with database-level locking for balance-affecting transactions
- Comprehensive audit logging of all business rule evaluations
- Rate limiting and anomaly detection on business-critical operations
- Input normalization before business rule evaluation (preventing case/encoding tricks)

---

## Cross-References

- [Web Application Threat Modeling](../00-methodology/webapp-threat-modeling.md) -- integrating logic analysis into threat models
- [Workflow Bypass](workflow-bypass.md) -- specific techniques for bypassing multi-step processes
- [Payment Manipulation](payment-manipulation.md) -- logic flaws in financial transactions
- [Race Conditions](../08-server-side-attacks/race-conditions.md) -- timing-based logic exploitation

---

## References

- OWASP WSTG: Testing for Business Logic (WSTG-BUSL-01 through BUSL-09)
- OWASP Top 10 2021: A04 Insecure Design
- "The Web Application Hacker's Handbook" -- Chapter 11: Attacking Application Logic
- CWE-840: Business Logic Errors
- OWASP Testing Guide v4.2: Business Logic Testing
