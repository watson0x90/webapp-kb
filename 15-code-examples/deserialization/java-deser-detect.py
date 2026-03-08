#!/usr/bin/env python3
"""
Java Deserialization Object Detector

Description:
    Detects Java serialized objects in HTTP responses, cookies, and request
    parameters by looking for known magic bytes (rO0AB base64, aced0005 hex).
    Can process Burp Suite XML exports or probe a list of URLs directly.
    Flags potential deserialization attack surfaces.

Usage:
    python java-deser-detect.py -u https://target.com/app
    python java-deser-detect.py --burp-export burp_traffic.xml
    python java-deser-detect.py -i urls.txt --check-cookies

Related KB Article:
    webapp-kb/07-injection/deserialization-java.md
"""

import argparse
import base64
import re
import sys
import xml.etree.ElementTree as ET
import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Java serialization magic bytes
JAVA_SERIAL_MAGIC_HEX = "aced0005"
JAVA_SERIAL_MAGIC_B64 = "rO0AB"

# Patterns to search in HTTP traffic
DETECTION_PATTERNS = [
    ("Base64 Java Object", re.compile(r"rO0AB[A-Za-z0-9+/=]+")),
    ("Hex Java Object", re.compile(r"aced0005[0-9a-fA-F]+")),
    ("ViewState with Java", re.compile(r"javax\.faces\.ViewState")),
    ("Java RMI", re.compile(r"(?:JRMI|java\.rmi)")),
    ("Spring Remoting", re.compile(r"application/x-java-serialized-object")),
    ("JBoss JMXInvoker", re.compile(r"JMXInvokerServlet|jmx-console")),
    ("Apache Shiro RememberMe", re.compile(r"rememberMe=[A-Za-z0-9+/=]+")),
    ("Jenkins CLI", re.compile(r"X-Jenkins|hudson")),
]

# Common endpoints known to handle serialized Java objects
KNOWN_ENDPOINTS = [
    "/invoker/JMXInvokerServlet",
    "/invoker/EJBInvokerServlet",
    "/jmx-console/",
    "/web-console/",
    "/status?full=true",
    "/_async/AsyncResponseService",
    "/wls-wsat/CoordinatorPortType",
]


def check_for_serialized_objects(data, source_label):
    """Check a string for Java serialized object patterns.

    Args:
        data: String data to scan
        source_label: Description of where the data came from

    Returns:
        List of finding dicts
    """
    findings = []
    for pattern_name, pattern in DETECTION_PATTERNS:
        matches = pattern.findall(data)
        for match in matches:
            findings.append({
                "source": source_label,
                "pattern": pattern_name,
                "match": match[:80] + ("..." if len(match) > 80 else ""),
            })
    return findings


def verify_java_object(data_bytes):
    """Verify if bytes represent a Java serialized object.

    Args:
        data_bytes: Raw bytes to check

    Returns:
        Boolean
    """
    if data_bytes[:2] == b"\xac\xed":
        return True
    # Try base64 decoding
    try:
        decoded = base64.b64decode(data_bytes)
        return decoded[:2] == b"\xac\xed"
    except Exception:
        return False


def scan_url(url, check_cookies, timeout, headers):
    """Scan a URL for Java serialized objects in responses and cookies.

    Args:
        url: Target URL
        check_cookies: Whether to inspect Set-Cookie headers
        timeout: Request timeout
        headers: Custom request headers

    Returns:
        List of finding dicts
    """
    findings = []
    try:
        resp = requests.get(url, timeout=timeout, verify=False,
                            allow_redirects=True, headers=headers)

        # Check response body
        findings.extend(check_for_serialized_objects(resp.text, "Body: %s" % url))

        # Check response headers
        for hdr_name, hdr_value in resp.headers.items():
            findings.extend(check_for_serialized_objects(
                hdr_value, "Header [%s]: %s" % (hdr_name, url)
            ))

        # Check cookies
        if check_cookies:
            for cookie in resp.cookies:
                findings.extend(check_for_serialized_objects(
                    cookie.value, "Cookie [%s]: %s" % (cookie.name, url)
                ))

        # Check content type for Java serialization
        ct = resp.headers.get("Content-Type", "")
        if "java-serialized" in ct or "x-java-object" in ct:
            findings.append({
                "source": "Content-Type: %s" % url,
                "pattern": "Java Serialization Content-Type",
                "match": ct,
            })

    except requests.RequestException as e:
        print("[!] Error scanning %s: %s" % (url, e), file=sys.stderr)

    return findings


def scan_known_endpoints(base_url, timeout, headers):
    """Probe known Java deserialization endpoints.

    Args:
        base_url: Base URL of the target application
        timeout: Request timeout
        headers: Custom request headers

    Returns:
        List of finding dicts for reachable endpoints
    """
    findings = []
    base = base_url.rstrip("/")
    for endpoint in KNOWN_ENDPOINTS:
        url = base + endpoint
        try:
            resp = requests.get(url, timeout=timeout, verify=False, headers=headers)
            if resp.status_code != 404:
                findings.append({
                    "source": "Known Endpoint",
                    "pattern": "Reachable (%d)" % resp.status_code,
                    "match": url,
                })
        except requests.RequestException:
            pass
    return findings


def parse_burp_export(filepath):
    """Parse a Burp Suite XML export file for Java serialized objects.

    Args:
        filepath: Path to Burp XML export

    Returns:
        List of finding dicts
    """
    findings = []
    try:
        tree = ET.parse(filepath)
        root = tree.getroot()
        for item in root.findall(".//item"):
            url_elem = item.find("url")
            url = url_elem.text if url_elem is not None else "unknown"

            # Check request
            req = item.find("request")
            if req is not None and req.text:
                data = req.text
                if req.get("base64", "false") == "true":
                    try:
                        data = base64.b64decode(req.text).decode("utf-8", errors="replace")
                    except Exception:
                        pass
                findings.extend(check_for_serialized_objects(data, "Request: %s" % url))

            # Check response
            resp = item.find("response")
            if resp is not None and resp.text:
                data = resp.text
                if resp.get("base64", "false") == "true":
                    try:
                        data = base64.b64decode(resp.text).decode("utf-8", errors="replace")
                    except Exception:
                        pass
                findings.extend(check_for_serialized_objects(data, "Response: %s" % url))

    except ET.ParseError as e:
        print("[!] XML parse error: %s" % e, file=sys.stderr)
    except IOError as e:
        print("[!] File error: %s" % e, file=sys.stderr)

    return findings


def main():
    parser = argparse.ArgumentParser(
        description="Java Deserialization Object Detector"
    )
    parser.add_argument("-u", "--url", default=None,
                        help="Single URL to scan")
    parser.add_argument("-i", "--input", default=None,
                        help="File with URLs (one per line)")
    parser.add_argument("--burp-export", default=None,
                        help="Burp Suite XML export file to analyze")
    parser.add_argument("--check-cookies", action="store_true",
                        help="Inspect cookie values for serialized objects")
    parser.add_argument("--check-known", action="store_true",
                        help="Probe known Java deser endpoints")
    parser.add_argument("--timeout", type=int, default=10,
                        help="Request timeout in seconds")

    args = parser.parse_args()

    headers = {"User-Agent": "Mozilla/5.0 (JavaDeserDetect/1.0)"}
    all_findings = []

    if args.burp_export:
        print("[*] Parsing Burp export: %s" % args.burp_export, file=sys.stderr)
        all_findings.extend(parse_burp_export(args.burp_export))

    urls = []
    if args.url:
        urls.append(args.url)
    if args.input:
        with open(args.input, "r") as f:
            urls.extend(line.strip() for line in f if line.strip())

    for url in urls:
        if not url.startswith("http"):
            url = "https://%s" % url
        print("[*] Scanning: %s" % url, file=sys.stderr)
        all_findings.extend(scan_url(url, args.check_cookies, args.timeout, headers))
        if args.check_known:
            all_findings.extend(scan_known_endpoints(url, args.timeout, headers))

    # Output results
    if all_findings:
        print("\n[+] Found %d potential Java serialization indicators:\n" % len(all_findings))
        for i, f in enumerate(all_findings, 1):
            print("  %d. [%s] %s" % (i, f["pattern"], f["source"]))
            print("     Match: %s" % f["match"])
    else:
        print("\n[-] No Java serialized objects detected")


if __name__ == "__main__":
    main()
