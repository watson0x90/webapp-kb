# Key Management Weaknesses

> **OWASP Mapping:** WSTG-CRYP-02 — Testing for Padding Oracle
> **OWASP Top 10:** A02:2021 — Cryptographic Failures
> **CWE:** CWE-320 (Key Management Errors)
> **Detection Risk:** Low
> **Impact Risk:** Critical

---

## Strategic Overview

Cryptographic key management is the weakest link in most application security architectures. Even applications using strong algorithms and proper modes of operation can be completely compromised if their keys are exposed, hardcoded, insufficiently rotated, or stored insecurely. From a penetration testing perspective, finding exposed keys is often easier and more impactful than attacking the cryptography itself.

Key management weaknesses span the entire key lifecycle: generation (weak or predictable keys), storage (hardcoded in source, committed to version control), distribution (sent over insecure channels), rotation (never rotated, old keys still valid), and destruction (keys not properly purged). Each phase presents distinct testing opportunities. The impact is almost always critical because a compromised key negates every cryptographic protection that depends on it.

## Technical Deep-Dive

### Exposed API Keys in Client-Side Code

Client-side JavaScript, mobile applications, and single-page applications frequently contain embedded API keys, service credentials, and secret tokens.

**Testing methodology:**

1. **JavaScript source review** — Search all loaded JavaScript files (original and minified) for key patterns:

```javascript
// Common patterns to search for
apiKey: "AIzaSy..."          // Google API key
api_key = "sk-..."           // OpenAI API key
aws_access_key_id = "AKIA..."  // AWS access key
Authorization: "Bearer ..."  // Hardcoded bearer tokens
client_secret: "..."         // OAuth client secrets
```

2. **Source map analysis** — If `.map` files are available, they reveal the original unminified source, often including comments with credentials.

3. **Webpack/bundle analysis** — Use browser devtools or dedicated tools to unpack webpack bundles and search for secrets in individual modules.

4. **Mobile application decompilation:**
   - Android: `apktool d app.apk` followed by string searches across smali and resource files.
   - iOS: Class-dump or Hopper for compiled binaries; check Info.plist and embedded frameworks.

**Automated scanning:**

```bash
# SecretFinder - search JavaScript files for secrets
python3 SecretFinder.py -i https://target.com/app.js -o cli

# Search downloaded JS files for common key patterns
grep -rn "api[_-]key\|apiKey\|secret\|token\|password\|AKIA\|AIzaSy" ./js_files/
```

**Common API key prefixes for identification:**

| Prefix       | Service             | Severity if Exposed     |
|-------------|---------------------|-------------------------|
| `AKIA`      | AWS Access Key       | Critical                |
| `AIzaSy`    | Google API Key       | Medium to High          |
| `sk-`       | OpenAI / Stripe      | Critical                |
| `ghp_`      | GitHub PAT           | High                    |
| `xoxb-`     | Slack Bot Token      | High                    |
| `SG.`       | SendGrid API Key     | Medium                  |
| `sk_live_`  | Stripe Secret Key    | Critical                |
| `sq0csp-`   | Square               | High                    |

### Exposed Secrets in Version Control

Git repositories frequently contain secrets in their commit history, even when the current codebase is clean.

**Testing approach:**

```bash
# TruffleHog - scan git history for secrets
trufflehog git https://github.com/target/repo --only-verified

# Gitleaks - scan local or remote repositories
gitleaks detect --source /path/to/repo -v

# Search git history for specific patterns
git log -p --all -S 'password' -- '*.py' '*.js' '*.yml' '*.json'
git log -p --all -S 'AKIA'
```

**High-value files to check if repository access is obtained:**

- `.env`, `.env.production`, `.env.local`
- `config.yml`, `config.json`, `settings.py`
- `docker-compose.yml` (environment sections)
- `Dockerfile` (ARG and ENV instructions)
- `.github/workflows/*.yml` (hardcoded secrets in CI/CD)
- `terraform.tfvars`, `*.tfstate` (infrastructure secrets)
- `wp-config.php`, `web.config`, `appsettings.json`
- `id_rsa`, `*.pem`, `*.key` (private keys)

**Git history mining:**
Even after secrets are removed from the current branch, they persist in git history. A `git log --diff-filter=D -- "*.env"` reveals deleted files that may have contained secrets. The `git show` command retrieves any historical file version.

### Hardcoded Keys in Configuration Files

When configuration files are exposed through directory traversal, backup files, or misconfigured servers, hardcoded keys become accessible:

**Common exposure vectors:**
- Path traversal: `../../config/database.yml`
- Backup files: `config.php.bak`, `web.config.old`, `.env.swp`
- Default paths: `/server-status`, `/elmah.axd`, `/.env`
- Debug endpoints: Stack traces containing configuration values
- Docker layer inspection: `docker history --no-trunc image_name`

### Key Rotation Testing

Assess whether the application implements key rotation and how it handles the transition:

1. **Does rotation exist?** — Check documentation, admin panels, or API endpoints for key rotation functionality. Many applications never rotate keys.
2. **Old key validity** — After rotation, test whether the previous key still works. Applications should maintain a brief grace period then invalidate old keys.
3. **Rotation frequency** — Long-lived keys accumulate exposure risk. API keys, signing keys, and encryption keys should have defined rotation schedules.
4. **Rotation impact** — Does rotation break active sessions? If not, the application may maintain backward compatibility that undermines the rotation's security benefit.

**Test procedure:**
```
1. Obtain a valid API key or token
2. Use the key to make a successful API call (baseline)
3. Trigger key rotation (if possible via admin interface)
4. Attempt the same API call with the old key
5. If the old key still works indefinitely, report as a finding
```

### Insufficient Key Length

Test cryptographic key lengths against current standards:

| Algorithm  | Minimum Key Length | Recommended           |
|-----------|-------------------|-----------------------|
| RSA       | 2048 bits         | 3072 or 4096 bits     |
| ECDSA     | 256 bits (P-256)  | 256 bits (P-256)      |
| AES       | 128 bits          | 256 bits              |
| HMAC      | 256 bits          | 256 bits              |
| DH        | 2048 bits         | 3072 bits             |

For JWT HMAC signing, the secret key must be at least as long as the hash output (256 bits for HS256, 384 bits for HS384, 512 bits for HS512). Many applications use short, human-readable passwords as HMAC secrets, making them vulnerable to brute-force.

### Key Material in Error Messages or Logs

Applications may inadvertently expose key material through:

- **Verbose error messages** — Database connection strings with passwords, API errors that echo the submitted key, stack traces containing decryption key variables.
- **Application logs** — Request logging that includes Authorization headers, debug logging that outputs decrypted values alongside keys.
- **Admin interfaces** — Settings pages that display API keys in cleartext rather than masked.

**Testing:**
1. Trigger errors by submitting invalid data to endpoints that process encrypted/signed data.
2. Check error responses for key material, connection strings, or internal paths.
3. If log access is available (log file exposure, admin panel), search for key patterns.

### Cloud Service Key Exposure

AWS, Azure, and GCP service credentials can be obtained through application vulnerabilities:

**SSRF to metadata service:**
```bash
# AWS IMDSv1 (if not restricted to IMDSv2)
curl http://169.254.169.254/latest/meta-data/iam/security-credentials/

# Azure Instance Metadata
curl -H "Metadata:true" "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/"

# GCP Metadata
curl -H "Metadata-Flavor: Google" "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"
```

**Misconfigured storage:**
- Public S3 buckets containing `.env` files or configuration exports.
- Azure Blob Storage with anonymous access containing connection strings.
- GCP Cloud Storage buckets with application backups.

**Test IAM key permissions:**
When AWS keys are found, enumerate their permissions without triggering GuardDuty detections:
```bash
# Check identity (low-risk call)
aws sts get-caller-identity --access-key-id AKIA... --secret-access-key ...

# Enumerate permissions with enumerate-iam
python3 enumerate-iam.py --access-key AKIA... --secret-key ...
```

### JWT Signing Key Weakness

JSON Web Tokens signed with HMAC algorithms (HS256/384/512) are vulnerable if the signing secret is weak:

```bash
# Brute-force JWT HMAC secret
hashcat -a 0 -m 16500 jwt.txt wordlist.txt

# jwt_tool brute-force
python3 jwt_tool.py JWT_TOKEN -C -d wordlist.txt

# Common weak secrets to test
# "secret", "password", "key", company name, default framework values
```

**If the signing key is recovered:**
- Forge arbitrary tokens with any claims (user ID, role, permissions).
- Escalate privileges by modifying the token payload.
- Create tokens for other users (account takeover).

See the JWT attacks guide for comprehensive JWT testing methodology.

### TLS Private Key Exposure

TLS private keys may be exposed through:

- **Web server misconfiguration** — The `.key` file served as static content.
- **Backup files** — Server backup archives containing the private key.
- **Shared hosting** — Insufficient file permissions allowing other tenants to read the key.
- **Git repositories** — Private keys committed to version control.
- **Heartbleed** — On unpatched servers, memory disclosure may include the private key (CVE-2014-0160).

**Impact:** A compromised TLS private key allows passive decryption of recorded traffic (if non-PFS cipher suites were used) and active man-in-the-middle attacks.

### Key Storage Best Practices Awareness

When reporting key management findings, recommend appropriate alternatives:

| Current Practice        | Recommended Alternative                         |
|------------------------|------------------------------------------------|
| Hardcoded in source     | Environment variables or secrets manager        |
| `.env` file in repo     | `.env` in `.gitignore`, secrets manager in prod |
| Config file on disk     | HashiCorp Vault, AWS Secrets Manager, Azure Key Vault |
| Database table          | Encrypted at rest with key in HSM/KMS           |
| Environment variables   | Acceptable for containers; secrets manager preferred |
| In-memory only          | Good for ephemeral keys; ensure not swapped to disk |

**Hardware Security Modules (HSMs)** provide the strongest key protection by performing cryptographic operations within tamper-resistant hardware, ensuring the key never exists in software memory.

### Tools Summary

| Tool          | Purpose                                      | Usage Context               |
|--------------|----------------------------------------------|-----------------------------|
| TruffleHog   | Scan git history for secrets                  | Repository access           |
| Gitleaks     | Static analysis for secrets in code           | Repository access           |
| SecretFinder | Extract secrets from JavaScript files         | Client-side analysis        |
| jwt_tool     | JWT analysis and HMAC secret brute-force      | Token testing               |
| hashcat      | HMAC key brute-force (mode 16500)             | Offline key cracking        |
| enumerate-iam| AWS key permission enumeration                | Cloud key validation        |
| GitDorker    | GitHub dork search for exposed secrets        | OSINT                       |

## Detection & Mitigation Awareness

Key management testing is predominantly passive. Searching source code, examining responses, and decoding tokens generate no distinguishable traffic patterns. Active components (SSRF to metadata services, JWT brute-force) may trigger detection:

- **Cloud provider alerts** — AWS GuardDuty detects metadata service access from unusual sources. Azure Defender flags anomalous managed identity token requests.
- **Rate limiting** — JWT brute-force is offline, but initial token collection and validation attempts may hit rate limits.
- **Secret scanning** — GitHub, GitLab, and AWS all have automated secret scanning that detects committed credentials and may notify the key owner.

**Key mitigation recommendations:**
- Implement automated secret scanning in CI/CD pipelines (pre-commit hooks with gitleaks).
- Use short-lived, automatically rotated credentials (AWS STS, OAuth refresh tokens).
- Apply least-privilege to all API keys and service accounts.
- Mask secrets in admin interfaces and log output.
- Monitor for credential use from unexpected locations or patterns.

## Cross-References

- [JavaScript Analysis](../02-reconnaissance/javascript-analysis.md) — Finding secrets in client-side code
- [JWT Attacks](../04-authentication-attacks/jwt-attacks.md) — JWT signing key exploitation

## References

- OWASP WSTG: Testing for Weak Cryptography (WSTG-CRYP-02)
- OWASP Key Management Cheat Sheet
- NIST SP 800-57: Recommendation for Key Management
- CWE-320: Key Management Errors
- TruffleHog: https://github.com/trufflesecurity/trufflehog
- Gitleaks: https://github.com/gitleaks/gitleaks
- SecretFinder: https://github.com/m4ll0k/SecretFinder
