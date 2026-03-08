#!/usr/bin/env python3
"""
.NET ViewState Decoder and Analyzer

Description:
    Fetches a URL and extracts the __VIEWSTATE field, decodes it from
    base64, and analyzes its structure. Detects whether MAC validation
    is enabled (if disabled, the ViewState is exploitable for RCE).
    Identifies ViewState version (v1 vs v2) and encryption status.

Usage:
    python viewstate-decoder.py -u https://target.com/login.aspx
    python viewstate-decoder.py --raw "BASE64_VIEWSTATE_STRING"
    python viewstate-decoder.py -u https://target.com/page.aspx --verbose

Related KB Article:
    webapp-kb/07-injection/deserialization-dotnet.md
"""

import argparse
import base64
import re
import struct
import sys
import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ViewState field patterns in HTML
VIEWSTATE_RE = re.compile(
    r'<input[^>]*name="__VIEWSTATE"[^>]*value="([^"]*)"',
    re.IGNORECASE
)
VIEWSTATE_GEN_RE = re.compile(
    r'<input[^>]*name="__VIEWSTATEGENERATOR"[^>]*value="([^"]*)"',
    re.IGNORECASE
)
EVENTVALIDATION_RE = re.compile(
    r'<input[^>]*name="__EVENTVALIDATION"[^>]*value="([^"]*)"',
    re.IGNORECASE
)

# ViewState v2 magic byte (0xFF 0x01) indicates serialized with
# LosFormatter version 2
VS2_MAGIC = b"\xff\x01"


def fetch_viewstate(url, timeout):
    """Fetch a URL and extract ViewState fields from the HTML.

    Args:
        url: Target URL
        timeout: Request timeout

    Returns:
        Dict with viewstate, generator, and eventvalidation values
    """
    try:
        resp = requests.get(url, timeout=timeout, verify=False,
                            headers={"User-Agent": "Mozilla/5.0 (ViewStateDecoder/1.0)"})
    except requests.RequestException as e:
        print("[!] Request failed: %s" % e, file=sys.stderr)
        sys.exit(1)

    result = {
        "viewstate": "",
        "generator": "",
        "eventvalidation": "",
        "asp_net_version": resp.headers.get("X-AspNet-Version", "Unknown"),
        "powered_by": resp.headers.get("X-Powered-By", "Unknown"),
    }

    vs_match = VIEWSTATE_RE.search(resp.text)
    if vs_match:
        result["viewstate"] = vs_match.group(1)

    gen_match = VIEWSTATE_GEN_RE.search(resp.text)
    if gen_match:
        result["generator"] = gen_match.group(1)

    ev_match = EVENTVALIDATION_RE.search(resp.text)
    if ev_match:
        result["eventvalidation"] = ev_match.group(1)

    return result


def decode_viewstate(b64_viewstate):
    """Decode a base64 ViewState and analyze its structure.

    Args:
        b64_viewstate: Base64-encoded ViewState string

    Returns:
        Dict with analysis results
    """
    analysis = {
        "raw_length": len(b64_viewstate),
        "decoded_length": 0,
        "version": "Unknown",
        "mac_enabled": "Unknown",
        "encrypted": False,
        "potential_mac_key_length": 0,
        "hex_preview": "",
        "notes": [],
    }

    try:
        raw = base64.b64decode(b64_viewstate)
    except Exception as e:
        analysis["notes"].append("Base64 decode failed: %s" % e)
        return analysis

    analysis["decoded_length"] = len(raw)
    analysis["hex_preview"] = raw[:32].hex()

    # Detect ViewState version
    if raw[:2] == VS2_MAGIC:
        analysis["version"] = "2.0 (LosFormatter v2)"
        analysis["notes"].append("Uses newer binary serialization format")
    elif raw[:2] == b"\xff\xfe":
        analysis["version"] = "Possibly encrypted or compressed"
        analysis["encrypted"] = True
    else:
        analysis["version"] = "1.0 (LosFormatter v1) or custom"

    # Check for MAC signature (last 20 bytes for HMAC-SHA1, 32 for SHA256)
    # If ViewState ends with a consistent block, MAC is likely present
    if len(raw) > 20:
        # Heuristic: try to detect if the last 20 or 32 bytes are a MAC
        # A MAC-less ViewState often starts with specific type markers
        analysis["potential_mac_key_length"] = _detect_mac_length(raw)
        if analysis["potential_mac_key_length"] > 0:
            analysis["mac_enabled"] = "Likely YES (signature length: %d bytes)" % (
                analysis["potential_mac_key_length"]
            )
        else:
            analysis["mac_enabled"] = "Possibly NO - POTENTIAL VULNERABILITY"
            analysis["notes"].append(
                "WARNING: ViewState without MAC validation may be exploitable. "
                "Use ysoserial.net to generate RCE payloads."
            )

    # Check for encryption indicators
    if analysis["encrypted"]:
        analysis["notes"].append("ViewState appears encrypted (ViewStateEncryptionMode=Always)")
    elif b"System.Web" in raw or b"__VIEWSTATE" in raw:
        analysis["notes"].append("Contains .NET type references (not encrypted)")
        analysis["encrypted"] = False

    return analysis


def _detect_mac_length(raw):
    """Heuristic to detect MAC signature length in ViewState.

    Checks if the ViewState has trailing bytes that look like a
    cryptographic hash (HMAC-SHA1=20, HMAC-SHA256=32).

    Args:
        raw: Raw decoded ViewState bytes

    Returns:
        Detected MAC length (0 if no MAC detected)
    """
    # ViewState with MAC: the data portion is followed by the hash
    # Without MAC: the raw bytes are purely serialized data
    # Heuristic: check if removing 20 or 32 bytes produces valid structure
    for mac_len in [32, 20]:
        if len(raw) > mac_len:
            data_portion = raw[:-mac_len]
            # Check if data portion starts with known markers
            if data_portion[:2] == VS2_MAGIC or data_portion[:1] in (b"\x01", b"\x02", b"\x05"):
                return mac_len
    return 0


def print_analysis(url, fields, analysis, verbose=False):
    """Print the ViewState analysis results.

    Args:
        url: Source URL
        fields: Extracted field values
        analysis: Analysis results dict
        verbose: Show extended details
    """
    print("\n" + "=" * 60)
    print("VIEWSTATE ANALYSIS")
    print("=" * 60)
    if url:
        print("URL:               %s" % url)
    print("ASP.NET Version:   %s" % fields.get("asp_net_version", "N/A"))
    print("X-Powered-By:      %s" % fields.get("powered_by", "N/A"))
    print("Generator:         %s" % (fields.get("generator") or "Not found"))
    print("-" * 60)
    print("ViewState Length:  %d chars (base64) / %d bytes (raw)" % (
        analysis["raw_length"], analysis["decoded_length"]
    ))
    print("Version:           %s" % analysis["version"])
    print("MAC Validation:    %s" % analysis["mac_enabled"])
    print("Encrypted:         %s" % ("Yes" if analysis["encrypted"] else "No"))

    if verbose:
        print("Hex Preview:       %s" % analysis["hex_preview"])

    if analysis["notes"]:
        print("\n[Notes]")
        for note in analysis["notes"]:
            print("  - %s" % note)

    # Security assessment
    print("\n[Security Assessment]")
    if "NO" in str(analysis["mac_enabled"]):
        print("  [CRITICAL] ViewState MAC validation appears disabled!")
        print("  -> Exploit with: ysoserial.net -g TypeConfuseDelegate "
              "-c 'command' -o base64 --minify")
    elif analysis["encrypted"]:
        print("  [OK] ViewState is encrypted")
    elif "YES" in str(analysis["mac_enabled"]):
        print("  [OK] MAC validation appears enabled")
        print("  -> Key bruteforce may be possible with Blacklist3r")
    else:
        print("  [UNKNOWN] Could not determine MAC validation status")

    if fields.get("eventvalidation"):
        print("  [INFO] EventValidation is present")


def main():
    parser = argparse.ArgumentParser(
        description=".NET ViewState Decoder and Analyzer"
    )
    parser.add_argument("-u", "--url", default=None,
                        help="URL to fetch ViewState from")
    parser.add_argument("--raw", default=None,
                        help="Raw base64 ViewState string to decode")
    parser.add_argument("--timeout", type=int, default=10,
                        help="Request timeout in seconds")
    parser.add_argument("--verbose", action="store_true",
                        help="Show hex preview and extended details")

    args = parser.parse_args()

    if not args.url and not args.raw:
        print("[!] Provide -u URL or --raw VIEWSTATE", file=sys.stderr)
        sys.exit(1)

    if args.raw:
        fields = {"asp_net_version": "N/A", "powered_by": "N/A", "generator": ""}
        analysis = decode_viewstate(args.raw)
        print_analysis(None, fields, analysis, args.verbose)
    else:
        print("[*] Fetching ViewState from: %s" % args.url, file=sys.stderr)
        fields = fetch_viewstate(args.url, args.timeout)
        if not fields["viewstate"]:
            print("[-] No __VIEWSTATE field found on this page")
            sys.exit(0)
        analysis = decode_viewstate(fields["viewstate"])
        print_analysis(args.url, fields, analysis, args.verbose)


if __name__ == "__main__":
    main()
