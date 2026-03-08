#!/usr/bin/env python3
"""
GraphQL Introspection Schema Dumper

Description:
    Sends an introspection query to a GraphQL endpoint, parses the full
    schema, and outputs all types, fields, queries, mutations, and
    subscriptions in a readable format. Supports custom authentication
    headers and proxy configuration.

Usage:
    python graphql-introspection-dumper.py -u https://target.com/graphql
    python graphql-introspection-dumper.py -u https://target.com/graphql \\
        -H "Authorization: Bearer TOKEN" --output schema.txt
    python graphql-introspection-dumper.py -u https://target.com/graphql \\
        --proxy http://127.0.0.1:8080

Related KB Article:
    webapp-kb/10-api-security/graphql-attacks.md
"""

import argparse
import json
import sys
import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

INTROSPECTION_QUERY = """
query IntrospectionQuery {
  __schema {
    queryType { name }
    mutationType { name }
    subscriptionType { name }
    types {
      kind
      name
      description
      fields(includeDeprecated: true) {
        name
        description
        args { name type { ...TypeRef } defaultValue }
        type { ...TypeRef }
        isDeprecated
        deprecationReason
      }
      inputFields { name type { ...TypeRef } defaultValue }
      interfaces { ...TypeRef }
      enumValues(includeDeprecated: true) { name description isDeprecated }
      possibleTypes { ...TypeRef }
    }
    directives { name description locations args { name type { ...TypeRef } } }
  }
}
fragment TypeRef on __Type {
  kind name
  ofType { kind name ofType { kind name ofType { kind name ofType { kind name } } } }
}
"""


def resolve_type(type_obj):
    """Recursively resolve a GraphQL type reference to a readable string.

    Args:
        type_obj: GraphQL __Type object dict

    Returns:
        Human-readable type string (e.g., '[String!]!')
    """
    if type_obj is None:
        return "Unknown"
    kind = type_obj.get("kind", "")
    name = type_obj.get("name", "")
    inner = type_obj.get("ofType")

    if kind == "NON_NULL":
        return "%s!" % resolve_type(inner)
    elif kind == "LIST":
        return "[%s]" % resolve_type(inner)
    else:
        return name or "Unknown"


def dump_schema(schema, output):
    """Parse and display the introspection schema.

    Args:
        schema: Parsed __schema dict from introspection response
        output: File-like object for output
    """
    query_type = schema.get("queryType", {}).get("name", "Query")
    mutation_type = schema.get("mutationType", {})
    mutation_name = mutation_type.get("name") if mutation_type else None
    sub_type = schema.get("subscriptionType", {})
    sub_name = sub_type.get("name") if sub_type else None

    types = schema.get("types", [])
    # Separate user-defined types from built-in (__) types
    user_types = [t for t in types if not t["name"].startswith("__")]
    builtin_types = [t for t in types if t["name"].startswith("__")]

    output.write("=" * 60 + "\n")
    output.write("GRAPHQL SCHEMA DUMP\n")
    output.write("=" * 60 + "\n\n")

    # Root types
    output.write("[Root Types]\n")
    output.write("  Query:        %s\n" % query_type)
    output.write("  Mutation:     %s\n" % (mutation_name or "N/A"))
    output.write("  Subscription: %s\n\n" % (sub_name or "N/A"))

    # Statistics
    obj_types = [t for t in user_types if t["kind"] == "OBJECT"]
    input_types = [t for t in user_types if t["kind"] == "INPUT_OBJECT"]
    enum_types = [t for t in user_types if t["kind"] == "ENUM"]
    output.write("[Statistics]\n")
    output.write("  Object types:      %d\n" % len(obj_types))
    output.write("  Input types:       %d\n" % len(input_types))
    output.write("  Enum types:        %d\n" % len(enum_types))
    output.write("  Total user types:  %d\n\n" % len(user_types))

    # Queries (fields on Query type)
    for t in user_types:
        if t["name"] == query_type and t.get("fields"):
            output.write("[Queries]\n")
            for field in t["fields"]:
                args_str = ", ".join(
                    "%s: %s" % (a["name"], resolve_type(a["type"]))
                    for a in field.get("args", [])
                )
                output.write("  %s(%s): %s\n" % (
                    field["name"], args_str, resolve_type(field["type"])
                ))
            output.write("\n")

    # Mutations
    if mutation_name:
        for t in user_types:
            if t["name"] == mutation_name and t.get("fields"):
                output.write("[Mutations]\n")
                for field in t["fields"]:
                    args_str = ", ".join(
                        "%s: %s" % (a["name"], resolve_type(a["type"]))
                        for a in field.get("args", [])
                    )
                    output.write("  %s(%s): %s\n" % (
                        field["name"], args_str, resolve_type(field["type"])
                    ))
                output.write("\n")

    # Object types with fields
    output.write("[Object Types]\n")
    for t in sorted(obj_types, key=lambda x: x["name"]):
        if t["name"] in (query_type, mutation_name, sub_name):
            continue
        output.write("  type %s {\n" % t["name"])
        for field in (t.get("fields") or []):
            output.write("    %s: %s\n" % (field["name"], resolve_type(field["type"])))
        output.write("  }\n\n")

    # Input types
    if input_types:
        output.write("[Input Types]\n")
        for t in sorted(input_types, key=lambda x: x["name"]):
            output.write("  input %s {\n" % t["name"])
            for field in (t.get("inputFields") or []):
                output.write("    %s: %s\n" % (field["name"], resolve_type(field["type"])))
            output.write("  }\n\n")

    # Enum types
    if enum_types:
        output.write("[Enum Types]\n")
        for t in sorted(enum_types, key=lambda x: x["name"]):
            values = [v["name"] for v in (t.get("enumValues") or [])]
            output.write("  enum %s { %s }\n" % (t["name"], ", ".join(values)))
        output.write("\n")


def main():
    parser = argparse.ArgumentParser(
        description="GraphQL Introspection Schema Dumper"
    )
    parser.add_argument("-u", "--url", required=True,
                        help="GraphQL endpoint URL")
    parser.add_argument("-H", "--header", action="append", default=[],
                        help="Custom header (e.g., 'Authorization: Bearer TOKEN')")
    parser.add_argument("--proxy", default=None,
                        help="HTTP proxy (e.g., http://127.0.0.1:8080)")
    parser.add_argument("-o", "--output", default=None,
                        help="Output file (default: stdout)")
    parser.add_argument("--timeout", type=int, default=15,
                        help="Request timeout in seconds")

    args = parser.parse_args()

    headers = {"Content-Type": "application/json"}
    for h in args.header:
        key, value = h.split(":", 1)
        headers[key.strip()] = value.strip()

    proxies = {"http": args.proxy, "https": args.proxy} if args.proxy else None

    print("[*] Sending introspection query to: %s" % args.url, file=sys.stderr)

    try:
        resp = requests.post(
            args.url,
            json={"query": INTROSPECTION_QUERY},
            headers=headers,
            proxies=proxies,
            timeout=args.timeout,
            verify=False
        )
        resp.raise_for_status()
    except requests.RequestException as e:
        print("[!] Request failed: %s" % e, file=sys.stderr)
        sys.exit(1)

    try:
        data = resp.json()
    except ValueError:
        print("[!] Response is not valid JSON", file=sys.stderr)
        sys.exit(1)

    if "errors" in data and "data" not in data:
        print("[!] Introspection disabled or errors returned:", file=sys.stderr)
        for err in data["errors"]:
            print("    %s" % err.get("message", err), file=sys.stderr)
        sys.exit(1)

    schema = data.get("data", {}).get("__schema")
    if not schema:
        print("[!] No schema data in response", file=sys.stderr)
        sys.exit(1)

    output = open(args.output, "w") if args.output else sys.stdout
    try:
        dump_schema(schema, output)
    finally:
        if args.output:
            output.close()

    print("[+] Schema dump complete", file=sys.stderr)


if __name__ == "__main__":
    main()
