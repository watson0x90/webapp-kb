# Wordlist Curation

> **OWASP Mapping:** N/A — Methodology
> **OWASP Top 10:** N/A
> **CWE:** N/A
> **Detection Risk:** N/A
> **Impact Risk:** N/A

---

## Strategic Overview

Wordlist quality is the single most important factor determining fuzzing success. A mediocre tool with an excellent wordlist will outperform an excellent tool with a generic wordlist every time. Content discovery, parameter fuzzing, and authentication testing all depend on feeding the right inputs to the target. This document covers the major public wordlist collections, techniques for building target-specific lists, technology-aware curation, and tooling for wordlist generation and management.

The goal is not to have the largest wordlist but the most relevant one. A 500-entry list crafted from the target's technology stack and naming conventions will find more endpoints than a 2-million-entry generic list that produces thousands of false positives and takes hours to run.

---

## Technical Deep-Dive

### Major Wordlist Collections

#### SecLists

SecLists (maintained by Daniel Miessler) is the de facto standard for security testing wordlists. Understanding its directory structure is essential.

**Directory structure overview:**

```
SecLists/
  Discovery/
    Web-Content/          # Directory/file brute-forcing
      common.txt          # ~4,700 entries, good starting point
      directory-list-2.3-medium.txt   # ~220,000 entries
      directory-list-2.3-big.txt      # ~1,273,000 entries
      raft-large-directories.txt      # ~62,000 directories
      raft-large-files.txt            # ~37,000 files
      big.txt                         # ~20,000 general entries
      SVNDigger/                      # SVN-derived paths
      Apache.fuzz.txt                 # Apache-specific
      IIS.fuzz.txt                    # IIS-specific
      CGIs.txt                        # Legacy CGI paths
    DNS/                  # Subdomain enumeration
      subdomains-top1million-5000.txt
      subdomains-top1million-20000.txt
      subdomains-top1million-110000.txt
    Infrastructure/       # Network service discovery
  Fuzzing/
    Databases/            # SQL injection payloads
    LFI/                  # Local file inclusion paths
      LFI-Jhaddix.txt     # Comprehensive LFI list
    command-injection/    # OS command injection
    XSS/                  # Cross-site scripting payloads
    Unicode.txt           # Unicode-based bypasses
    special-chars.txt     # Special character testing
  Passwords/
    Common-Credentials/   # username:password combos
    Leaked-Databases/     # Real-world leaked passwords
    Honeypot-Captures/    # Captured from honeypots
    darkweb2017-top10000.txt
    rockyou.txt           # Classic leaked password list
  Usernames/              # Username enumeration
  Pattern-Matching/       # Regex patterns for grep/analysis
```

**Selecting the right list for the job:**

| Task | Recommended List | Size |
|------|-----------------|------|
| Quick directory scan | `common.txt` | ~4,700 |
| Thorough directory scan | `directory-list-2.3-medium.txt` | ~220,000 |
| File extension brute-force | `raft-large-files.txt` | ~37,000 |
| Subdomain enum | `subdomains-top1million-5000.txt` (start small) | 5,000 |
| Parameter discovery | `burp-parameter-names.txt` | ~6,400 |
| LFI testing | `LFI-Jhaddix.txt` | ~900 |
| Password spraying | `darkweb2017-top10000.txt` | 10,000 |

#### Assetnote Wordlists

Assetnote generates wordlists from real-world internet scanning data, making them reflect actual paths and endpoints found on production systems.

```
https://wordlists.assetnote.io/
```

**Key advantages over SecLists:**
- Derived from scanning millions of hosts, so entries reflect real deployments
- Technology-specific lists generated from actual application crawls
- Updated more frequently than static collections
- Better coverage for modern frameworks (React, Angular, Next.js)

**When to use Assetnote vs SecLists:**
- Use Assetnote when targeting modern web applications, SPAs, or APIs
- Use SecLists for broader coverage, legacy applications, or specialized payload lists
- Combine both for thorough assessments: Assetnote for discovery, SecLists for attack payloads

**Key Assetnote lists:**
- `httparchive_directories_1m.txt` -- top 1M directories from HTTP Archive
- `httparchive_parameters_top_1m.txt` -- common parameters
- Technology-specific: `aspx.txt`, `jsp.txt`, `php.txt`

#### FuzzDB

FuzzDB is organized into attack patterns and predictable resource locations.

```
FuzzDB/
  attack/                 # Attack payloads by category
    sql-injection/
    xss/
    os-cmd-execution/
    file-upload/
    path-traversal/
  discovery/
    predictable-filepaths/ # Known default paths by technology
      cgi/
      cms/
      webservers/
    DNS/
  regex/                   # Useful regex patterns
  wordlists-misc/         # General purpose lists
```

**Key distinction:** FuzzDB separates _attack patterns_ (payloads designed to trigger vulnerabilities) from _discovery lists_ (paths/files expected to exist). This mirrors the two-phase approach: discover first, then attack.

### Building Target-Specific Wordlists

Generic wordlists miss application-specific endpoints. Building custom lists from the target dramatically improves discovery rates.

#### CeWL: Website Content Scraping

CeWL crawls the target website and extracts words to build a custom wordlist:

```bash
# Basic usage: crawl 3 levels deep, minimum word length 5
cewl -d 3 -m 5 https://target.com -w custom.txt

# Include email addresses found
cewl -d 3 -m 5 -e --email_file emails.txt https://target.com -w custom.txt

# With authentication
cewl -d 2 -m 5 --auth_type basic --auth_user admin --auth_pass pass123 \
  https://target.com -w custom.txt

# Include words from metadata (PDFs, Office docs)
cewl -d 2 -m 5 --meta --meta_file meta.txt https://target.com -w custom.txt

# Lowercase all words for consistency
cewl -d 3 -m 5 --lowercase https://target.com -w custom.txt
```

CeWL output is useful for password lists (company-specific terms), directory names (product names, internal terminology), and parameter names derived from page content.

#### JavaScript Endpoint Extraction

Modern applications expose significant logic and endpoint information in JavaScript files. LinkFinder extracts URLs and paths:

```bash
# Run LinkFinder against a single JS file
python3 linkfinder.py -i https://target.com/static/app.js -o cli

# Run against all JS on a domain
python3 linkfinder.py -i https://target.com -d -o results.html

# Extract just paths from LinkFinder output and create wordlist
python3 linkfinder.py -i https://target.com -d -o cli | \
  grep -oP '(?<=["\x27])/[a-zA-Z0-9/_-]+' | sort -u > js_endpoints.txt
```

Manual extraction with regex when LinkFinder is not available:

```bash
# Download all JS files and extract paths
curl -s https://target.com/static/app.js | \
  grep -oP '["'"'"'](/api/[a-zA-Z0-9/_-]+)["'"'"']' | \
  tr -d "\"'" | sort -u > api_paths.txt
```

#### Wayback Machine Mining

Historical URLs reveal endpoints that may still exist but are no longer linked:

```bash
# Extract all paths from Wayback Machine
waybackurls target.com | grep -oP '/[a-zA-Z0-9_/-]+' | sort -u > wayback_paths.txt

# Filter for specific extensions
waybackurls target.com | grep -iE '\.(php|asp|jsp|json|xml|config)' | sort -u > wayback_files.txt

# Extract just directory paths
waybackurls target.com | grep -oP '/[a-zA-Z0-9_-]+/' | sort -u > wayback_dirs.txt

# Extract parameters from historical URLs
waybackurls target.com | grep '?' | \
  grep -oP '[?&]([a-zA-Z0-9_]+)=' | tr -d '?&=' | sort -u > wayback_params.txt
```

#### API Naming Convention Generation

Applications follow predictable naming patterns. Generate candidates from observed conventions:

```bash
# If you observe /api/getUser and /api/getOrder, generate:
# getAccount, getProduct, getPayment, getInvoice, getSession
# createUser, createOrder, createAccount
# deleteUser, deleteOrder, updateUser, updateOrder

# Common CRUD patterns
for verb in get create update delete list search; do
  for noun in user account order product payment invoice session config; do
    echo "${verb}${noun^}"   # camelCase: getUser
    echo "${verb}_${noun}"   # snake_case: get_user
    echo "${verb}-${noun}"   # kebab-case: get-user
  done
done | sort -u > api_endpoints.txt
```

#### GAP (Burp Extension) for Parameter and Path Extraction

GAP (Get All Parameters) extracts parameters from Burp traffic:

1. Install GAP from the BApp Store
2. Browse the application through Burp proxy
3. Right-click target in Site Map, select "Get All Parameters"
4. GAP extracts: URL parameters, form fields, JSON keys, JavaScript variables, HTML attributes
5. Export results as a wordlist for parameter fuzzing

### Wordlist Management

#### Merging and Deduplication

```bash
# Merge multiple wordlists and deduplicate
cat list1.txt list2.txt list3.txt | sort -u > merged.txt

# Merge with count of duplicates (shows most common entries)
cat list1.txt list2.txt list3.txt | sort | uniq -c | sort -rn > frequency.txt

# Filter by length (remove entries shorter than 3 or longer than 50 chars)
awk 'length >= 3 && length <= 50' merged.txt > filtered.txt

# Remove lines matching patterns (comments, blank lines, binary garbage)
grep -v '^#' merged.txt | grep -v '^$' | grep -P '^[\x20-\x7E]+$' > clean.txt

# Remove entries containing specific unwanted patterns
grep -v -E '\.(jpg|png|gif|css|ico|woff)$' merged.txt > no_static.txt
```

#### Python Wordlist Management Script

```python
#!/usr/bin/env python3
"""Merge, deduplicate, and analyze wordlists with statistics."""

import argparse
import os
import sys
from collections import Counter
from pathlib import Path


def load_wordlist(filepath):
    """Load a wordlist file, stripping whitespace and ignoring blank/comment lines."""
    entries = []
    with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith('#'):
                entries.append(line)
    return entries


def merge_and_deduplicate(input_files, output_file, case_sensitive=True):
    """Merge multiple wordlists, deduplicate, and write output with stats."""
    all_entries = []
    file_stats = {}

    for filepath in input_files:
        entries = load_wordlist(filepath)
        file_stats[filepath] = len(entries)
        all_entries.extend(entries)

    total_raw = len(all_entries)

    if not case_sensitive:
        all_entries = [e.lower() for e in all_entries]

    # Count frequency before dedup
    freq = Counter(all_entries)
    unique_entries = sorted(set(all_entries))
    total_unique = len(unique_entries)
    duplicates_removed = total_raw - total_unique

    # Length statistics
    lengths = [len(e) for e in unique_entries]
    avg_length = sum(lengths) / len(lengths) if lengths else 0
    max_length = max(lengths) if lengths else 0
    min_length = min(lengths) if lengths else 0

    # Write output
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write('\n'.join(unique_entries) + '\n')

    # Print statistics
    print(f"{'=' * 55}")
    print(f"  Wordlist Merge Report")
    print(f"{'=' * 55}")
    print(f"  Input files:")
    for fp, count in file_stats.items():
        print(f"    {os.path.basename(fp):40s} {count:>8,} entries")
    print(f"{'─' * 55}")
    print(f"  Total raw entries:        {total_raw:>12,}")
    print(f"  Unique entries:           {total_unique:>12,}")
    print(f"  Duplicates removed:       {duplicates_removed:>12,}")
    print(f"  Dedup ratio:              {duplicates_removed/total_raw*100:>11.1f}%")
    print(f"{'─' * 55}")
    print(f"  Entry length (min/avg/max): {min_length}/{avg_length:.0f}/{max_length}")
    print(f"  Output: {output_file}")
    print(f"{'=' * 55}")

    # Show top duplicates
    top_dupes = freq.most_common(10)
    if top_dupes[0][1] > 1:
        print(f"\n  Top duplicated entries:")
        for entry, count in top_dupes:
            if count > 1:
                print(f"    {count:>4}x  {entry[:60]}")


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Merge and deduplicate wordlists')
    parser.add_argument('inputs', nargs='+', help='Input wordlist files')
    parser.add_argument('-o', '--output', required=True, help='Output file')
    parser.add_argument('-i', '--case-insensitive', action='store_true',
                        help='Case-insensitive deduplication')
    args = parser.parse_args()

    merge_and_deduplicate(args.inputs, args.output, not args.case_insensitive)
```

**Usage:**

```bash
python3 wordlist_merge.py seclists_common.txt assetnote_dirs.txt custom.txt \
  -o final_wordlist.txt
```

### Technology-Specific Wordlists

Selecting wordlist entries based on the identified technology stack dramatically reduces scan time and increases hit rate.

#### PHP Applications

```
# Extensions
.php, .phtml, .inc, .php3, .php5, .php7, .phps

# Common paths
/wp-admin/, /wp-content/, /wp-includes/
/administrator/, /admin/, /login.php
/config.php, /configuration.php, /settings.php
/info.php, /phpinfo.php, /test.php
/xmlrpc.php, /install.php, /setup.php
/phpmyadmin/, /pma/, /myadmin/
/uploads/, /images/, /tmp/
```

#### Java / J2EE Applications

```
# Extensions
.jsp, .jsf, .do, .action, .jspx, .faces, .seam

# Common paths
/WEB-INF/web.xml, /WEB-INF/classes/
/META-INF/MANIFEST.MF, /META-INF/context.xml
/manager/html, /admin-console/
/invoker/EJBInvokerServlet, /invoker/JMXInvokerServlet
/jmx-console/, /web-console/
/actuator/, /actuator/env, /actuator/health
/swagger-ui.html, /swagger-ui/, /api-docs
/jolokia/, /console/
```

#### .NET Applications

```
# Extensions
.aspx, .ashx, .asmx, .axd, .svc, .cshtml, .config

# Common paths
/elmah.axd, /trace.axd, /ScriptResource.axd
/WebResource.axd, /glimpse.axd
/web.config, /Global.asax
/_layouts/, /_vti_bin/
/Telerik.Web.UI.WebResource.axd
/api/, /odata/
/signalr/, /signalr/negotiate
```

#### Node.js Applications

```
# Extensions
.js, .json, .mjs

# Common paths
/api/, /api/v1/, /api/v2/
/graphql, /graphiql, /playground
/socket.io/, /ws/
/package.json, /package-lock.json
/.env, /.env.local, /.env.production
/node_modules/ (rarely exposed but worth checking)
/.git/, /.gitignore
/server.js, /app.js, /index.js
/health, /healthcheck, /ready
/metrics, /debug/, /status
```

#### Python (Django / Flask)

```
# Extensions
.py, .pyc

# Common paths (Django)
/admin/, /admin/login/
/static/, /media/
/api/, /api/v1/
/accounts/login/, /accounts/register/
/__debug__/, /silk/

# Common paths (Flask)
/console (Werkzeug debugger)
/static/, /api/
/swagger/, /docs/
/health, /status
```

### Wordlist Generation Tools

#### CeWL (Custom Word List Generator)

Already covered above. Best for: target-specific content words, password list generation from corporate websites.

#### Crunch (Pattern-Based Generation)

```bash
# Generate all 4-character lowercase combinations
crunch 4 4 abcdefghijklmnopqrstuvwxyz -o four_chars.txt

# Generate with specific pattern (@ = lowercase, , = uppercase, % = number, ^ = symbol)
crunch 8 8 -t @@@@%%%% -o users.txt    # e.g., abcd1234

# Generate with a specific charset
crunch 3 5 admin01234 -o admin_combos.txt
```

#### Mentalist (Rule-Based Wordlist Generation)

GUI tool for creating wordlists using rules (append, prepend, case toggling, substitution):

1. Load a base wordlist (e.g., company names, project names)
2. Apply transformations: capitalize, append numbers (01-99), append years (2024-2026), append special chars
3. Export resulting combinations

#### Custom Python Generation

```python
#!/usr/bin/env python3
"""Generate wordlists from base words with extensions, prefixes, and suffixes."""

base_words = ["admin", "user", "api", "config", "backup", "test", "dev", "staging"]
extensions = [".php", ".asp", ".aspx", ".jsp", ".html", ".json", ".xml", ".bak", ".old", ".txt"]
prefixes = ["", "_", ".", "old_", "backup_", "new_", "tmp_"]
suffixes = ["", "2", "_old", "_bak", "_backup", "_test", "_dev", ".bak", ".old", "1", "2024", "2025"]

results = set()
for word in base_words:
    for prefix in prefixes:
        for suffix in suffixes:
            results.add(f"{prefix}{word}{suffix}")
            for ext in extensions:
                results.add(f"{prefix}{word}{suffix}{ext}")

for entry in sorted(results):
    print(entry)
```

### Organizing Wordlists for Reuse

Recommended directory structure for a personal wordlist repository:

```
wordlists/
  discovery/
    directories/           # Directory brute-force lists
    files/                 # File name lists
    parameters/            # Parameter name lists
    subdomains/            # Subdomain enumeration
    vhosts/                # Virtual host names
  technology/
    php/
    java/
    dotnet/
    nodejs/
    python/
  attack-payloads/
    sqli/
    xss/
    lfi/
    rce/
    ssti/
  target-specific/
    clientA/               # Per-engagement custom lists
    clientB/
  passwords/
    common/
    leaked/
    custom/
```

Keep a `README.txt` in each directory noting the source and last update date. Version control the repository with Git (excluding very large files or leaked password databases).

---

## Detection & Mitigation Awareness

Wordlist-based fuzzing generates high volumes of requests. Defenders detect this through:

- **Request volume:** Hundreds or thousands of requests per minute to non-existent paths
- **Sequential patterns:** Alphabetically ordered paths reveal wordlist usage
- **Known wordlist signatures:** WAFs maintain signatures of common SecLists entries
- **Response ratio:** High 404/403 ratio indicates brute-forcing

**Evasion considerations:**
- Randomize wordlist order: `shuf wordlist.txt > randomized.txt`
- Throttle request rate to blend with normal traffic
- Use smaller, targeted wordlists instead of massive generic ones
- Distribute scans across time windows

---

## Cross-References

- [Content Discovery](../02-reconnaissance/content-discovery.md) -- Using curated wordlists for directory and file discovery
- [Parameter and Input Fuzzing](parameter-and-input-fuzzing.md) -- Applying parameter wordlists in fuzzing workflows

---

## References

- SecLists: https://github.com/danielmiessler/SecLists
- Assetnote Wordlists: https://wordlists.assetnote.io/
- FuzzDB: https://github.com/fuzzdb-project/fuzzdb
- CeWL: https://github.com/digininja/CeWL
- LinkFinder: https://github.com/GerbenJav);avelen/LinkFinder
- waybackurls: https://github.com/tomnomnom/waybackurls
- GAP (Burp Extension): https://portswigger.net/bappstore/
- Crunch: https://sourceforge.net/projects/crunch-wordlist/
- Mentalist: https://github.com/sc0tfree/mentalist
