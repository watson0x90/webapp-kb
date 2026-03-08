#!/usr/bin/env python3
"""
HTTP Security Header Checker

Description:
    Checks security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options,
    Referrer-Policy, Permissions-Policy, CORS) for a list of URLs. Grades each
    header and provides an overall security posture score. Outputs findings as
    a formatted table or CSV.

Usage:
    python header-security-checker.py -u https://example.com
    python header-security-checker.py -i urls.txt -o report.csv
    python header-security-checker.py -u https://example.com --verbose

Related KB Article:
    webapp-kb/04-configuration/security-headers.md
"""

import argparse
import csv
import sys
import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Security headers to check with their expected presence and values
SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "description": "HSTS - Enforces HTTPS connections",
        "required": True,
        "check": lambda v: "max-age=" in v.lower() if v else False,
        "ideal": "max-age=31536000; includeSubDomains; preload",
    },
    "Content-Security-Policy": {
        "description": "CSP - Controls resource loading",
        "required": True,
        "check": lambda v: bool(v) and "unsafe-inline" not in v,
        "ideal": "default-src 'self'; script-src 'self'",
    },
    "X-Frame-Options": {
        "description": "Clickjacking protection",
        "required": True,
        "check": lambda v: v.upper() in ("DENY", "SAMEORIGIN") if v else False,
        "ideal": "DENY",
    },
    "X-Content-Type-Options": {
        "description": "MIME type sniffing prevention",
        "required": True,
        "check": lambda v: v.lower() == "nosniff" if v else False,
        "ideal": "nosniff",
    },
    "Referrer-Policy": {
        "description": "Controls referrer information",
        "required": True,
        "check": lambda v: v.lower() in (
            "no-referrer", "same-origin", "strict-origin",
            "strict-origin-when-cross-origin", "no-referrer-when-downgrade"
        ) if v else False,
        "ideal": "strict-origin-when-cross-origin",
    },
    "Permissions-Policy": {
        "description": "Controls browser feature access",
        "required": False,
        "check": lambda v: bool(v),
        "ideal": "camera=(), microphone=(), geolocation=()",
    },
    "X-XSS-Protection": {
        "description": "Legacy XSS filter (deprecated but checked)",
        "required": False,
        "check": lambda v: v == "0" if v else True,  # Should be 0 or absent
        "ideal": "0 (or absent, rely on CSP instead)",
    },
    "Cross-Origin-Opener-Policy": {
        "description": "COOP - Cross-origin isolation",
        "required": False,
        "check": lambda v: bool(v),
        "ideal": "same-origin",
    },
    "Cross-Origin-Resource-Policy": {
        "description": "CORP - Restricts resource sharing",
        "required": False,
        "check": lambda v: bool(v),
        "ideal": "same-origin",
    },
}

# Dangerous headers that should not be exposed
DANGEROUS_HEADERS = [
    "Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version",
]


def check_url(url, timeout):
    """Check security headers for a given URL.

    Args:
        url: Target URL
        timeout: Request timeout

    Returns:
        Dict with URL, header findings, score, and dangerous headers
    """
    try:
        resp = requests.get(
            url, timeout=timeout, verify=False,
            allow_redirects=True,
            headers={"User-Agent": "SecurityHeaderChecker/1.0"}
        )
    except requests.RequestException as e:
        return {"url": url, "error": str(e), "findings": [], "score": 0}

    findings = []
    passed = 0
    total = 0

    for header_name, config in SECURITY_HEADERS.items():
        value = resp.headers.get(header_name, "")
        present = bool(value)
        secure = config["check"](value)

        if config["required"]:
            total += 1
            if present and secure:
                status = "PASS"
                passed += 1
            elif present:
                status = "WARN"
            else:
                status = "FAIL"
        else:
            if present and secure:
                status = "PASS"
                passed += 1
                total += 1
            elif present:
                status = "WARN"
                total += 1
            else:
                status = "INFO"

        findings.append({
            "header": header_name,
            "status": status,
            "value": value if value else "(missing)",
            "description": config["description"],
            "ideal": config["ideal"],
        })

    # Check for dangerous information disclosure headers
    dangerous_found = []
    for dh in DANGEROUS_HEADERS:
        val = resp.headers.get(dh, "")
        if val:
            dangerous_found.append("%s: %s" % (dh, val))

    score = (passed / total * 100) if total > 0 else 0

    return {
        "url": url,
        "error": None,
        "findings": findings,
        "score": score,
        "dangerous": dangerous_found,
    }


def print_table(result, verbose=False):
    """Print findings as a formatted table.

    Args:
        result: Result dict from check_url
        verbose: Show additional details
    """
    print("\n" + "=" * 70)
    print("URL: %s" % result["url"])
    print("Score: %.0f%%" % result["score"])
    print("=" * 70)

    if result.get("error"):
        print("[!] Error: %s" % result["error"])
        return

    print("%-35s  %-6s  %s" % ("HEADER", "STATUS", "VALUE"))
    print("-" * 70)
    for f in result["findings"]:
        value_display = f["value"][:40] if len(f["value"]) > 40 else f["value"]
        print("%-35s  %-6s  %s" % (f["header"], f["status"], value_display))
        if verbose and f["status"] in ("FAIL", "WARN"):
            print("  -> Recommended: %s" % f["ideal"])

    if result.get("dangerous"):
        print("\n[!] Information Disclosure Headers:")
        for dh in result["dangerous"]:
            print("    %s" % dh)


def main():
    parser = argparse.ArgumentParser(description="HTTP Security Header Checker")
    parser.add_argument("-u", "--url", default=None,
                        help="Single URL to check")
    parser.add_argument("-i", "--input", default=None,
                        help="File with URLs (one per line)")
    parser.add_argument("-o", "--output", default=None,
                        help="Output CSV file")
    parser.add_argument("--timeout", type=int, default=10,
                        help="Request timeout in seconds")
    parser.add_argument("--verbose", action="store_true",
                        help="Show recommended values for failures")

    args = parser.parse_args()

    urls = []
    if args.url:
        urls.append(args.url)
    if args.input:
        with open(args.input, "r") as f:
            urls.extend(line.strip() for line in f if line.strip())

    if not urls:
        print("[!] Provide -u URL or -i file", file=sys.stderr)
        sys.exit(1)

    results = []
    for url in urls:
        if not url.startswith("http"):
            url = "https://%s" % url
        print("[*] Checking: %s" % url, file=sys.stderr)
        result = check_url(url, args.timeout)
        results.append(result)
        print_table(result, args.verbose)

    # Write CSV if requested
    if args.output:
        with open(args.output, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["URL", "Header", "Status", "Value", "Description"])
            for result in results:
                for finding in result.get("findings", []):
                    writer.writerow([
                        result["url"], finding["header"],
                        finding["status"], finding["value"],
                        finding["description"]
                    ])
        print("\n[+] CSV report written to: %s" % args.output, file=sys.stderr)


if __name__ == "__main__":
    main()
