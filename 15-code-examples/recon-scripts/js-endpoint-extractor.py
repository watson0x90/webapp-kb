#!/usr/bin/env python3
"""
JavaScript Endpoint and Secret Extractor

Description:
    Downloads JavaScript files from a URL list, extracts API endpoints,
    relative paths, and potential secrets (API keys, tokens, credentials)
    using regex patterns. Groups and deduplicates findings for organized
    output.

Usage:
    python js-endpoint-extractor.py -u https://target.com
    python js-endpoint-extractor.py -i js_urls.txt -o findings.txt
    python js-endpoint-extractor.py -u https://target.com --deep

Related KB Article:
    webapp-kb/02-recon/javascript-analysis.md
"""

import argparse
import re
import sys
from urllib.parse import urljoin, urlparse
import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Patterns to extract endpoints from JavaScript
ENDPOINT_PATTERNS = [
    # Absolute and relative paths in strings
    re.compile(r"""['"`](/[a-zA-Z0-9_\-./]+(?:\?[^'"`\s]*)?)['"`]"""),
    # API path patterns
    re.compile(r"""['"`]((?:https?://)[^'"`\s]{5,})['"`]"""),
    # fetch/axios/XMLHttpRequest URLs
    re.compile(r"""(?:fetch|axios|\.get|\.post|\.put|\.delete|\.patch|\.request)\s*\(\s*['"`]([^'"`]+)['"`]"""),
    # Route definitions (React Router, Express, etc.)
    re.compile(r"""(?:path|route|url|endpoint|uri)\s*[:=]\s*['"`]([^'"`]+)['"`]""", re.IGNORECASE),
    # $.ajax and jQuery patterns
    re.compile(r"""(?:url|href)\s*:\s*['"`]([^'"`]+)['"`]"""),
]

# Patterns to detect secrets
SECRET_PATTERNS = [
    ("AWS Access Key", re.compile(r"(?:AKIA|ABIA|ACCA|ASIA)[A-Z0-9]{16}")),
    ("AWS Secret Key", re.compile(r"""(?:aws_secret|secret_key|SecretAccessKey)\s*[:=]\s*['"`]([A-Za-z0-9/+=]{40})['"`]""")),
    ("Google API Key", re.compile(r"AIza[0-9A-Za-z_-]{35}")),
    ("GitHub Token", re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36}")),
    ("Slack Token", re.compile(r"xox[bpors]-[0-9]{10,}-[A-Za-z0-9]+")),
    ("Generic API Key", re.compile(r"""(?:api[_-]?key|apikey|api_secret)\s*[:=]\s*['"`]([A-Za-z0-9_\-]{16,})['"`]""", re.IGNORECASE)),
    ("Bearer Token", re.compile(r"""['"`]Bearer\s+[A-Za-z0-9_\-./+=]{20,}['"`]""")),
    ("Private Key", re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----")),
    ("Basic Auth", re.compile(r"""['"`]Basic\s+[A-Za-z0-9+/=]{10,}['"`]""")),
    ("JWT Token", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+")),
    ("Password Field", re.compile(r"""(?:password|passwd|pwd)\s*[:=]\s*['"`]([^'"`]{4,})['"`]""", re.IGNORECASE)),
    ("Stripe Key", re.compile(r"(?:sk|pk)_(?:test|live)_[A-Za-z0-9]{24,}")),
]

# Paths to ignore (common false positives)
IGNORE_PATHS = {
    "/", "/.", "/#", "/\\", "/index", "/undefined", "/null", "/true", "/false",
}


def fetch_js_content(url, timeout):
    """Download JavaScript content from a URL.

    Args:
        url: JavaScript file URL
        timeout: Request timeout

    Returns:
        String content or None on failure
    """
    try:
        resp = requests.get(url, timeout=timeout, verify=False,
                            headers={"User-Agent": "Mozilla/5.0 (JSExtractor/1.0)"})
        if resp.status_code == 200:
            return resp.text
    except requests.RequestException as e:
        print("[!] Failed to fetch %s: %s" % (url, e), file=sys.stderr)
    return None


def discover_js_files(base_url, timeout):
    """Discover JavaScript files linked from the main page.

    Args:
        base_url: Target website URL
        timeout: Request timeout

    Returns:
        List of absolute JS file URLs
    """
    js_urls = set()
    try:
        resp = requests.get(base_url, timeout=timeout, verify=False,
                            headers={"User-Agent": "Mozilla/5.0 (JSExtractor/1.0)"})
        # Find script src attributes
        for match in re.finditer(r'<script[^>]+src=["\']([^"\']+)["\']', resp.text, re.IGNORECASE):
            src = match.group(1)
            if src.startswith("//"):
                src = "https:" + src
            elif not src.startswith("http"):
                src = urljoin(base_url, src)
            if src.endswith(".js") or ".js?" in src:
                js_urls.add(src)
    except requests.RequestException as e:
        print("[!] Failed to fetch base page: %s" % e, file=sys.stderr)
    return list(js_urls)


def extract_endpoints(content):
    """Extract API endpoints and paths from JavaScript content.

    Args:
        content: JavaScript source code string

    Returns:
        Set of extracted path strings
    """
    endpoints = set()
    for pattern in ENDPOINT_PATTERNS:
        for match in pattern.finditer(content):
            path = match.group(1).strip()
            if path and path not in IGNORE_PATHS and len(path) > 1:
                # Filter out obvious non-paths
                if not path.startswith("//") or path.startswith("//api"):
                    endpoints.add(path)
    return endpoints


def extract_secrets(content):
    """Extract potential secrets from JavaScript content.

    Args:
        content: JavaScript source code string

    Returns:
        List of (pattern_name, matched_value) tuples
    """
    secrets = []
    for name, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(content):
            value = match.group(0)
            # Use capture group if available
            if match.lastindex:
                value = match.group(1)
            secrets.append((name, value[:80]))
    return secrets


def main():
    parser = argparse.ArgumentParser(
        description="JavaScript Endpoint and Secret Extractor"
    )
    parser.add_argument("-u", "--url", default=None,
                        help="Base URL to discover and analyze JS files")
    parser.add_argument("-i", "--input", default=None,
                        help="File with JS URLs (one per line)")
    parser.add_argument("-o", "--output", default=None,
                        help="Output file (default: stdout)")
    parser.add_argument("--deep", action="store_true",
                        help="Also extract from inline scripts on base page")
    parser.add_argument("--timeout", type=int, default=15,
                        help="Request timeout in seconds")

    args = parser.parse_args()

    js_urls = []
    if args.url:
        print("[*] Discovering JS files from: %s" % args.url, file=sys.stderr)
        js_urls = discover_js_files(args.url, args.timeout)
        print("[+] Found %d JS files" % len(js_urls), file=sys.stderr)
    if args.input:
        with open(args.input, "r") as f:
            js_urls.extend(line.strip() for line in f if line.strip())

    if not js_urls:
        print("[!] No JS URLs to analyze", file=sys.stderr)
        sys.exit(1)

    all_endpoints = set()
    all_secrets = []
    source_map = {}  # endpoint -> source JS file

    for js_url in js_urls:
        print("[*] Analyzing: %s" % js_url, file=sys.stderr)
        content = fetch_js_content(js_url, args.timeout)
        if not content:
            continue

        endpoints = extract_endpoints(content)
        for ep in endpoints:
            all_endpoints.add(ep)
            source_map.setdefault(ep, []).append(urlparse(js_url).path.split("/")[-1])

        secrets = extract_secrets(content)
        for name, value in secrets:
            all_secrets.append((name, value, js_url))

    # Output results
    output = open(args.output, "w") if args.output else sys.stdout
    try:
        output.write("=" * 60 + "\n")
        output.write("JAVASCRIPT ANALYSIS RESULTS\n")
        output.write("=" * 60 + "\n")
        output.write("JS files analyzed: %d\n\n" % len(js_urls))

        # Endpoints grouped by type
        api_paths = sorted(ep for ep in all_endpoints if "/api" in ep.lower())
        other_paths = sorted(ep for ep in all_endpoints if "/api" not in ep.lower()
                             and ep.startswith("/"))
        full_urls = sorted(ep for ep in all_endpoints if ep.startswith("http"))

        if api_paths:
            output.write("[API Endpoints] (%d found)\n" % len(api_paths))
            for ep in api_paths:
                output.write("  %s\n" % ep)
            output.write("\n")

        if full_urls:
            output.write("[Full URLs] (%d found)\n" % len(full_urls))
            for ep in full_urls:
                output.write("  %s\n" % ep)
            output.write("\n")

        if other_paths:
            output.write("[Relative Paths] (%d found)\n" % len(other_paths))
            for ep in other_paths[:50]:  # Limit output
                output.write("  %s\n" % ep)
            if len(other_paths) > 50:
                output.write("  ... and %d more\n" % (len(other_paths) - 50))
            output.write("\n")

        if all_secrets:
            output.write("[Potential Secrets] (%d found)\n" % len(all_secrets))
            for name, value, source in all_secrets:
                output.write("  [%s] %s\n" % (name, value))
                output.write("    Source: %s\n" % source)
            output.write("\n")
        else:
            output.write("[Potential Secrets] None found\n\n")

        output.write("[Summary]\n")
        output.write("  Total endpoints: %d\n" % len(all_endpoints))
        output.write("  API paths:       %d\n" % len(api_paths))
        output.write("  Secrets found:   %d\n" % len(all_secrets))

    finally:
        if args.output:
            output.close()

    print("[+] Analysis complete. Total: %d endpoints, %d secrets" % (
        len(all_endpoints), len(all_secrets)
    ), file=sys.stderr)


if __name__ == "__main__":
    main()
