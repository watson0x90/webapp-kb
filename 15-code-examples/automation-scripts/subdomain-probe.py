#!/usr/bin/env python3
"""
Subdomain Probe

Description:
    Takes a list of subdomains, probes each with HTTP/HTTPS requests,
    and extracts page titles, status codes, redirect chains, server
    headers, and technology indicators. Outputs results as CSV for
    further analysis and triaging.

Usage:
    python subdomain-probe.py -i subdomains.txt -o results.csv
    python subdomain-probe.py -i subdomains.txt --threads 20 --timeout 5
    cat subdomains.txt | python subdomain-probe.py -o results.csv

Related KB Article:
    webapp-kb/02-recon/subdomain-enumeration.md
"""

import argparse
import csv
import re
import sys
import requests
import urllib3
from concurrent.futures import ThreadPoolExecutor, as_completed

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Technology detection patterns in response headers
TECH_PATTERNS = {
    "Server": {
        "nginx": r"nginx",
        "Apache": r"Apache",
        "IIS": r"Microsoft-IIS",
        "CloudFront": r"CloudFront",
        "Cloudflare": r"cloudflare",
    },
    "X-Powered-By": {
        "PHP": r"PHP",
        "ASP.NET": r"ASP\.NET",
        "Express": r"Express",
        "Next.js": r"Next\.js",
    },
}

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def detect_technologies(headers):
    """Detect technologies from HTTP response headers.

    Args:
        headers: Response headers dict

    Returns:
        Comma-separated string of detected technologies
    """
    techs = []
    for header_name, patterns in TECH_PATTERNS.items():
        value = headers.get(header_name, "")
        for tech_name, pattern in patterns.items():
            if re.search(pattern, value, re.IGNORECASE):
                techs.append(tech_name)
    # Check for additional indicators
    if "X-Amz-" in str(headers):
        techs.append("AWS")
    if headers.get("X-Azure-Ref"):
        techs.append("Azure")
    return ", ".join(techs) if techs else ""


def extract_title(html_content):
    """Extract the page title from HTML content.

    Args:
        html_content: Raw HTML string

    Returns:
        Title string or empty string
    """
    match = TITLE_RE.search(html_content[:10000])  # Only check first 10KB
    if match:
        title = match.group(1).strip()
        # Clean whitespace and limit length
        title = re.sub(r"\s+", " ", title)
        return title[:100]
    return ""


def probe_subdomain(subdomain, timeout, follow_redirects):
    """Probe a subdomain with both HTTP and HTTPS.

    Args:
        subdomain: Hostname to probe
        timeout: Request timeout in seconds
        follow_redirects: Whether to follow redirects

    Returns:
        List of result dicts (one per successful protocol)
    """
    results = []
    subdomain = subdomain.strip().lower()
    if not subdomain:
        return results

    for scheme in ["https", "http"]:
        url = "%s://%s" % (scheme, subdomain)
        try:
            resp = requests.get(
                url,
                timeout=timeout,
                verify=False,
                allow_redirects=follow_redirects,
                headers={"User-Agent": "Mozilla/5.0 (SubdomainProbe/1.0)"}
            )
            title = extract_title(resp.text)
            techs = detect_technologies(resp.headers)
            redirect_url = ""
            if resp.history:
                redirect_url = resp.url

            results.append({
                "subdomain": subdomain,
                "url": url,
                "status_code": resp.status_code,
                "title": title,
                "content_length": len(resp.content),
                "server": resp.headers.get("Server", ""),
                "technologies": techs,
                "redirect_to": redirect_url,
                "content_type": resp.headers.get("Content-Type", ""),
            })
            # If HTTPS works, skip HTTP
            if scheme == "https":
                break
        except requests.ConnectionError:
            continue
        except requests.Timeout:
            results.append({
                "subdomain": subdomain,
                "url": url,
                "status_code": 0,
                "title": "TIMEOUT",
                "content_length": 0,
                "server": "",
                "technologies": "",
                "redirect_to": "",
                "content_type": "",
            })
        except requests.RequestException:
            continue

    return results


def main():
    parser = argparse.ArgumentParser(description="Subdomain HTTP Prober")
    parser.add_argument("-i", "--input", default=None,
                        help="Input file with subdomains (default: stdin)")
    parser.add_argument("-o", "--output", default=None,
                        help="Output CSV file (default: stdout)")
    parser.add_argument("--threads", type=int, default=10,
                        help="Concurrent threads (default: 10)")
    parser.add_argument("--timeout", type=int, default=8,
                        help="Request timeout in seconds (default: 8)")
    parser.add_argument("--no-follow", action="store_true",
                        help="Do not follow redirects")

    args = parser.parse_args()

    # Read subdomains
    if args.input:
        with open(args.input, "r") as f:
            subdomains = [line.strip() for line in f if line.strip()]
    else:
        subdomains = [line.strip() for line in sys.stdin if line.strip()]

    if not subdomains:
        print("[!] No subdomains provided", file=sys.stderr)
        sys.exit(1)

    print("[*] Probing %d subdomains with %d threads" % (
        len(subdomains), args.threads
    ), file=sys.stderr)

    all_results = []
    completed = 0

    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        futures = {
            executor.submit(probe_subdomain, sd, args.timeout, not args.no_follow): sd
            for sd in subdomains
        }
        for future in as_completed(futures):
            completed += 1
            results = future.result()
            all_results.extend(results)
            sys.stderr.write("\r[*] Progress: %d/%d | Alive: %d" % (
                completed, len(subdomains), len(all_results)
            ))
            sys.stderr.flush()

    print("\n", file=sys.stderr)

    # Write CSV output
    fieldnames = [
        "subdomain", "url", "status_code", "title", "content_length",
        "server", "technologies", "redirect_to", "content_type"
    ]
    output = open(args.output, "w", newline="") if args.output else sys.stdout
    try:
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()
        for row in sorted(all_results, key=lambda r: r["subdomain"]):
            writer.writerow(row)
    finally:
        if args.output:
            output.close()

    print("[+] Found %d alive subdomains out of %d" % (
        len(all_results), len(subdomains)
    ), file=sys.stderr)


if __name__ == "__main__":
    main()
