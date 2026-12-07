#!/usr/bin/env python3
"""
SSL Certificate Expiry Checker
------------------------------
Checks how many days are left before the SSL/TLS certificate of one or more
domains expires. Uses only the Python standard library.

Examples:
    python ssl_expiry_checker.py google.com github.com
    python ssl_expiry_checker.py example.com:8443 --warn 45 --critical 14
    python ssl_expiry_checker.py -f domains.txt --csv report.csv --json report.json

domains.txt format: one host per line (optionally host:port), '#' for comments.

Exit codes: 0 = all OK, 1 = at least one WARNING, 2 = at least one
CRITICAL / EXPIRED / ERROR (handy for cron jobs and monitoring).
"""

import argparse
import csv
import json
import socket
import ssl
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

DEFAULT_PORT = 443
DEFAULT_TIMEOUT = 10
DEFAULT_WARN_DAYS = 30
DEFAULT_CRITICAL_DAYS = 7


def parse_target(target: str):
    """Split 'host[:port]' (also strips http(s):// and paths)."""
    target = target.strip()
    for prefix in ("https://", "http://"):
        if target.lower().startswith(prefix):
            target = target[len(prefix):]
    target = target.split("/")[0]
    if ":" in target:
        host, _, port = target.rpartition(":")
        try:
            return host, int(port)
        except ValueError:
            return target, DEFAULT_PORT
    return target, DEFAULT_PORT


def get_certificate(host: str, port: int, timeout: int) -> dict:
    """Connect over TLS and return the peer certificate as a dict."""
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            return tls.getpeercert()


def _name_to_str(name_tuples) -> str:
    """Turn the cert's nested subject/issuer tuples into a readable string."""
    parts = []
    for rdn in name_tuples or ():
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts)


def check_domain(target: str, warn: int, critical: int, timeout: int) -> dict:
    host, port = parse_target(target)
    result = {
        "host": host,
        "port": port,
        "status": "ERROR",
        "days_left": None,
        "expires_on": None,
        "issuer": None,
        "subject": None,
        "error": None,
    }

    try:
        cert = get_certificate(host, port, timeout)
        not_after = datetime.strptime(
            cert["notAfter"], "%b %d %H:%M:%S %Y %Z"
        ).replace(tzinfo=timezone.utc)
        days_left = (not_after - datetime.now(timezone.utc)).days

        if days_left < 0:
            status = "EXPIRED"
        elif days_left <= critical:
            status = "CRITICAL"
        elif days_left <= warn:
            status = "WARNING"
        else:
            status = "OK"

        result.update(
            status=status,
            days_left=days_left,
            expires_on=not_after.strftime("%Y-%m-%d %H:%M UTC"),
            issuer=_name_to_str(cert.get("issuer")),
            subject=_name_to_str(cert.get("subject")),
        )

    except ssl.SSLCertVerificationError as e:
        # An expired certificate fails verification (verify_code 10).
        if getattr(e, "verify_code", None) == 10:
            result.update(status="EXPIRED", error="Certificate has expired")
        else:
            result["error"] = f"Certificate verification failed: {e.verify_message}"
    except socket.gaierror:
        result["error"] = "DNS lookup failed (host not found)"
    except socket.timeout:
        result["error"] = f"Connection timed out after {timeout}s"
    except ConnectionRefusedError:
        result["error"] = "Connection refused"
    except (ssl.SSLError, OSError) as e:
        result["error"] = f"{type(e).__name__}: {e}"
    except Exception as e:  # keep one bad host from killing the whole run
        result["error"] = f"Unexpected error: {e}"

    return result


def load_targets(args) -> list:
    targets = list(args.domains)
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            for line in fh:
                line = line.split("#")[0].strip()
                if line:
                    targets.append(line)
    # de-duplicate while preserving order
    return list(dict.fromkeys(targets))


COLORS = {
    "OK": "\033[92m",
    "WARNING": "\033[93m",
    "CRITICAL": "\033[91m",
    "EXPIRED": "\033[91m",
    "ERROR": "\033[95m",
}
RESET = "\033[0m"


def print_table(results: list, use_color: bool):
    header = f"{'DOMAIN':<35} {'STATUS':<9} {'DAYS':>5}  {'EXPIRES ON':<22} DETAILS"
    print(header)
    print("-" * len(header))
    for r in results:
        name = r["host"] if r["port"] == DEFAULT_PORT else f"{r['host']}:{r['port']}"
        days = "-" if r["days_left"] is None else str(r["days_left"])
        status = r["status"]
        if use_color:
            status = f"{COLORS.get(status, '')}{status:<9}{RESET}"
        else:
            status = f"{status:<9}"
        details = r["error"] or (r["issuer"] or "")
        print(f"{name:<35} {status} {days:>5}  {(r['expires_on'] or '-'):<22} {details}")


def main():
    parser = argparse.ArgumentParser(description="SSL certificate expiry checker")
    parser.add_argument("domains", nargs="*", help="domains to check (host or host:port)")
    parser.add_argument("-f", "--file", help="text file with one domain per line")
    parser.add_argument("--warn", type=int, default=DEFAULT_WARN_DAYS,
                        help=f"warning threshold in days (default {DEFAULT_WARN_DAYS})")
    parser.add_argument("--critical", type=int, default=DEFAULT_CRITICAL_DAYS,
                        help=f"critical threshold in days (default {DEFAULT_CRITICAL_DAYS})")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT,
                        help=f"connection timeout in seconds (default {DEFAULT_TIMEOUT})")
    parser.add_argument("--workers", type=int, default=10, help="parallel checks (default 10)")
    parser.add_argument("--csv", help="write results to a CSV file")
    parser.add_argument("--json", help="write results to a JSON file")
    parser.add_argument("--no-color", action="store_true", help="disable colored output")
    args = parser.parse_args()

    targets = load_targets(args)
    if not targets:
        parser.error("provide at least one domain or use -f/--file")
    if args.critical > args.warn:
        parser.error("--critical must be less than or equal to --warn")

    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        results = list(pool.map(
            lambda t: check_domain(t, args.warn, args.critical, args.timeout), targets
        ))

    # most urgent first; errors/expired on top
    results.sort(key=lambda r: (r["days_left"] is not None, r["days_left"] or 0))

    print_table(results, use_color=sys.stdout.isatty() and not args.no_color)

    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(results[0].keys()))
            writer.writeheader()
            writer.writerows(results)
        print(f"\nCSV report saved to {args.csv}")

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(results, fh, indent=2)
        print(f"JSON report saved to {args.json}")

    statuses = {r["status"] for r in results}
    if statuses & {"CRITICAL", "EXPIRED", "ERROR"}:
        sys.exit(2)
    if "WARNING" in statuses:
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
