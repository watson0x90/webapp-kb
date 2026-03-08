#!/usr/bin/env python3
"""
API Endpoint Fuzzer

Description:
    Takes a base URL and wordlist, fuzzes for API endpoints using multiple
    HTTP methods (GET, POST, PUT, DELETE, PATCH). Reports interesting
    status codes, response sizes, and content patterns. Supports
    authentication headers and rate limiting.

Usage:
    python api-endpoint-fuzzer.py -u https://api.target.com -w wordlist.txt
    python api-endpoint-fuzzer.py -u https://api.target.com/api/v1 \\
        -w wordlist.txt -m GET POST -H "Authorization: Bearer TOKEN"
    python api-endpoint-fuzzer.py -u https://api.target.com \\
        -w wordlist.txt --filter-codes 200 201 403 405

Related KB Article:
    webapp-kb/10-api-security/api-enumeration.md
"""

import argparse
import sys
import time
import requests
import urllib3
from concurrent.futures import ThreadPoolExecutor, as_completed

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Default wordlist entries if no file is provided
DEFAULT_WORDS = [
    "admin", "api", "auth", "config", "console", "dashboard", "debug",
    "docs", "graphql", "health", "info", "internal", "login", "metrics",
    "openapi", "profile", "register", "reset", "schema", "search",
    "settings", "signup", "status", "swagger", "test", "token", "upload",
    "user", "users", "version", "webhook", "v1", "v2", "v3",
]

# Status codes considered interesting
INTERESTING_CODES = {200, 201, 204, 301, 302, 307, 401, 403, 405, 500}

# Common API prefixes to try
API_PREFIXES = ["", "/api", "/api/v1", "/api/v2", "/v1", "/v2"]


def fuzz_endpoint(base_url, path, method, headers, proxies, timeout):
    """Send a request to a single endpoint and return results.

    Args:
        base_url: Base URL without trailing slash
        path: Path to append
        method: HTTP method string
        headers: Request headers dict
        proxies: Proxy configuration dict
        timeout: Request timeout in seconds

    Returns:
        Dict with endpoint, method, status, length, and content_type, or None
    """
    url = "%s/%s" % (base_url.rstrip("/"), path.lstrip("/"))
    try:
        resp = requests.request(
            method, url,
            headers=headers,
            proxies=proxies,
            timeout=timeout,
            verify=False,
            allow_redirects=False
        )
        return {
            "url": url,
            "method": method,
            "status": resp.status_code,
            "length": len(resp.content),
            "content_type": resp.headers.get("Content-Type", "N/A"),
            "redirect": resp.headers.get("Location", ""),
        }
    except requests.ConnectionError:
        return None
    except requests.Timeout:
        return {"url": url, "method": method, "status": 0, "length": 0,
                "content_type": "TIMEOUT", "redirect": ""}
    except requests.RequestException:
        return None


def load_wordlist(path):
    """Load wordlist from file, one word per line.

    Args:
        path: File path to wordlist

    Returns:
        List of strings
    """
    try:
        with open(path, "r") as f:
            return [line.strip() for line in f if line.strip() and not line.startswith("#")]
    except IOError as e:
        print("[!] Cannot read wordlist: %s" % e, file=sys.stderr)
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="API Endpoint Fuzzer")
    parser.add_argument("-u", "--url", required=True,
                        help="Base URL (e.g., https://api.target.com)")
    parser.add_argument("-w", "--wordlist", default=None,
                        help="Path to wordlist file (default: built-in list)")
    parser.add_argument("-m", "--methods", nargs="+",
                        default=["GET", "POST"],
                        help="HTTP methods to test (default: GET POST)")
    parser.add_argument("-H", "--header", action="append", default=[],
                        help="Custom header (repeatable)")
    parser.add_argument("--filter-codes", nargs="+", type=int, default=None,
                        help="Only show these status codes")
    parser.add_argument("--hide-codes", nargs="+", type=int, default=[404],
                        help="Hide these status codes (default: 404)")
    parser.add_argument("--threads", type=int, default=10,
                        help="Concurrent threads (default: 10)")
    parser.add_argument("--delay", type=float, default=0.0,
                        help="Delay between requests in seconds")
    parser.add_argument("--timeout", type=int, default=10,
                        help="Request timeout in seconds")
    parser.add_argument("--proxy", default=None,
                        help="HTTP proxy URL")
    parser.add_argument("--prefixes", action="store_true",
                        help="Also try common API path prefixes")
    parser.add_argument("-o", "--output", default=None,
                        help="Output file for results")

    args = parser.parse_args()

    words = load_wordlist(args.wordlist) if args.wordlist else DEFAULT_WORDS
    headers = {"User-Agent": "Mozilla/5.0 (API Fuzzer)"}
    for h in args.header:
        key, value = h.split(":", 1)
        headers[key.strip()] = value.strip()
    proxies = {"http": args.proxy, "https": args.proxy} if args.proxy else None
    filter_set = set(args.filter_codes) if args.filter_codes else None
    hide_set = set(args.hide_codes)

    # Build path list
    paths = list(words)
    if args.prefixes:
        expanded = []
        for prefix in API_PREFIXES:
            for word in words:
                expanded.append("%s/%s" % (prefix, word))
        paths = expanded

    total = len(paths) * len(args.methods)
    print("[*] Target: %s" % args.url, file=sys.stderr)
    print("[*] Words: %d | Methods: %s | Total requests: %d" % (
        len(paths), ", ".join(args.methods), total
    ), file=sys.stderr)

    results = []
    completed = 0

    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        futures = {}
        for path in paths:
            for method in args.methods:
                future = executor.submit(
                    fuzz_endpoint, args.url, path, method,
                    headers, proxies, args.timeout
                )
                futures[future] = (path, method)
                if args.delay > 0:
                    time.sleep(args.delay)

        for future in as_completed(futures):
            completed += 1
            result = future.result()
            if result is None:
                continue

            status = result["status"]
            if filter_set and status not in filter_set:
                continue
            if status in hide_set:
                continue

            results.append(result)
            sys.stderr.write("\r[*] Progress: %d/%d | Found: %d" % (
                completed, total, len(results)
            ))
            sys.stderr.flush()

    print("\n", file=sys.stderr)

    # Sort results by status code
    results.sort(key=lambda r: (r["status"], r["url"]))

    output = open(args.output, "w") if args.output else sys.stdout
    try:
        output.write("%-6s  %-7s  %-8s  %-30s  %s\n" % (
            "STATUS", "METHOD", "LENGTH", "CONTENT-TYPE", "URL"
        ))
        output.write("-" * 100 + "\n")
        for r in results:
            line = "%-6d  %-7s  %-8d  %-30s  %s" % (
                r["status"], r["method"], r["length"],
                r["content_type"][:30], r["url"]
            )
            if r.get("redirect"):
                line += "  -> %s" % r["redirect"]
            output.write(line + "\n")
    finally:
        if args.output:
            output.close()

    print("[+] Found %d interesting endpoints" % len(results), file=sys.stderr)


if __name__ == "__main__":
    main()
