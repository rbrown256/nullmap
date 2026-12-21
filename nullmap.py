#!/usr/bin/env python3
"""
shomap.py - Passive Nmap-style port monitor powered by Shodan and InternetDB.

Outputs Nmap-formatted results to stdout and writes .nmap, .xml, and .gnmap files.
"""

import argparse
import concurrent.futures
import datetime
import ipaddress
import json
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from typing import Dict, List, Optional, Tuple

NMAP_SIM_VERSION = "7.94"
INTERNETDB_URL = "https://internetdb.shodan.io/{ip}"
SHODAN_HOST_URL = "https://api.shodan.io/shodan/host/{ip}"
SHODAN_SEARCH_URL = "https://api.shodan.io/shodan/host/search"


def clean_xml_str(text: str) -> str:
    """Strip control characters that are invalid in XML 1.0."""
    if not text:
        return ""
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(text))


def clean_gnmap_str(text: str) -> str:
    """Sanitise strings for grepable output by removing slashes and newlines."""
    if not text:
        return ""
    return re.sub(r"[\r\n/]+", " ", str(text)).strip()


def lookup_service(port: int, proto: str = "tcp") -> str:
    """Resolve a standard service name for a port/protocol pair."""
    try:
        return socket.getservbyport(port, proto)
    except OSError:
        return "unknown"


def http_get_json(url: str, timeout: int = 15, retries: int = 3) -> Tuple[int, Optional[dict]]:
    """Perform a GET request and return (status_code, parsed_json_or_none)."""
    headers = {"User-Agent": "shomap/1.0 (passive-monitor)"}
    for attempt in range(retries):
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                return resp.status, json.loads(body)
        except urllib.error.HTTPError as err:
            if err.code == 404:
                return 404, None
            if err.code == 429 and attempt < retries - 1:
                time.sleep(1.5 * (attempt + 1))
                continue
            try:
                err_body = err.read().decode("utf-8", errors="replace")
                return err.code, json.loads(err_body)
            except Exception:
                return err.code, None
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
            if attempt < retries - 1:
                time.sleep(1.0 * (attempt + 1))
                continue
            return 0, None
    return 0, None


def parse_targets(raw_targets: List[str]) -> Tuple[List[str], List[str]]:
    """
    Parse CLI targets into:
      - individual_ips: deduplicated list of IPv4/IPv6 addresses
      - cidrs: list of CIDR strings (for efficient Shodan search queries)
    """
    seen_ips = set()
    ordered_ips: List[str] = []
    cidrs: List[str] = []

    for item in raw_targets:
        item = item.strip()
        if not item or item.startswith("#"):
            continue

        # Handle CIDR or single IP
        try:
            if "/" in item:
                net = ipaddress.ip_network(item, strict=False)
                cidrs.append(str(net))
                for ip in net:
                    ip_str = str(ip)
                    if ip_str not in seen_ips:
                        seen_ips.add(ip_str)
                        ordered_ips.append(ip_str)
                continue
            else:
                ip_obj = ipaddress.ip_address(item)
                ip_str = str(ip_obj)
                if ip_str not in seen_ips:
                    seen_ips.add(ip_str)
                    ordered_ips.append(ip_str)
                continue
        except ValueError:
            pass

        # Handle hostname resolution
        try:
            resolved_ip = socket.gethostbyname(item)
            if resolved_ip not in seen_ips:
                seen_ips.add(resolved_ip)
                ordered_ips.append(resolved_ip)
        except socket.gaierror:
            print(f"Warning: Could not resolve target '{item}', skipping.", file=sys.stderr)

    return ordered_ips, cidrs


def query_internetdb(ip: str) -> Optional[dict]:
    """Query Shodan InternetDB for a single IP."""
    status, data = http_get_json(INTERNETDB_URL.format(ip=ip))
    if status != 200 or not data:
        return None

    ports_map = {}
    for port in data.get("ports", []):
        proto = "tcp"
        ports_map[(int(port), proto)] = {
            "service": lookup_service(int(port), proto),
            "product": "",
            "version": "",
        }

    if not ports_map:
        return None

    return {
        "ip": data.get("ip", ip),
        "hostnames": data.get("hostnames", []),
        "ports": ports_map,
    }


def query_shodan_host(ip: str, api_key: str) -> Tuple[int, Optional[dict]]:
    """Query the Shodan /shodan/host/{ip} endpoint."""
    url = f"{SHODAN_HOST_URL.format(ip=ip)}?{urllib.parse.urlencode({'key': api_key})}"
    status, data = http_get_json(url)
    if status != 200 or not data:
        return status, None

    ports_map = {}
    for entry in data.get("data", []):
        port = int(entry.get("port", 0))
        if not port:
            continue
        proto = entry.get("transport", "tcp").lower()
        shodan_mod = entry.get("_shodan", {}).get("module", "")
        service = lookup_service(port, proto)
        if service == "unknown" and shodan_mod:
            service = shodan_mod.split("-")[0]

        product = entry.get("product", "") or ""
        version = entry.get("version", "") or ""

        key = (port, proto)
        existing = ports_map.get(key)
        if not existing or (not existing["product"] and product):
            ports_map[key] = {
                "service": service,
                "product": product,
                "version": version,
            }

    if not ports_map:
        return status, None

    return status, {
        "ip": data.get("ip_str", ip),
        "hostnames": data.get("hostnames", []),
        "ports": ports_map,
    }


def query_shodan_cidr(cidr: str, api_key: str) -> Tuple[int, Dict[str, dict]]:
    """Query Shodan search API for an entire CIDR block (net:<cidr>)."""
    hosts: Dict[str, dict] = {}
    page = 1

    while True:
        params = urllib.parse.urlencode(
            {"key": api_key, "query": f"net:{cidr}", "page": page}
        )
        url = f"{SHODAN_SEARCH_URL}?{params}"
        status, data = http_get_json(url)
        if status != 200 or not data:
            return status, hosts

        matches = data.get("matches", [])
        if not matches:
            break

        for entry in matches:
            ip = entry.get("ip_str")
            port = int(entry.get("port", 0))
            if not ip or not port:
                continue

            proto = entry.get("transport", "tcp").lower()
            shodan_mod = entry.get("_shodan", {}).get("module", "")
            service = lookup_service(port, proto)
            if service == "unknown" and shodan_mod:
                service = shodan_mod.split("-")[0]

            product = entry.get("product", "") or ""
            version = entry.get("version", "") or ""

            if ip not in hosts:
                hosts[ip] = {
                    "ip": ip,
                    "hostnames": list(entry.get("hostnames", [])),
                    "ports": {},
                }
            else:
                for hn in entry.get("hostnames", []):
                    if hn not in hosts[ip]["hostnames"]:
                        hosts[ip]["hostnames"].append(hn)

            key = (port, proto)
            existing = hosts[ip]["ports"].get(key)
            if not existing or (not existing["product"] and product):
                hosts[ip]["ports"][key] = {
                    "service": service,
                    "product": product,
                    "version": version,
                }

        total = data.get("total", 0)
        if page * 100 >= total:
            break
        page += 1
        time.sleep(1.1)  # Respect Shodan API 1 req/sec rate limit

    return 200, hosts


def collect_results(
    ips: List[str],
    cidrs: List[str],
    api_key: Optional[str],
    threads: int,
) -> Dict[str, dict]:
    """Gather port data using either Shodan API or InternetDB."""
    results: Dict[str, dict] = {}

    if api_key:
        covered_ips = set()
        fallback_ips: List[str] = []

        # Use net: search for CIDRs first to minimise API calls
        for cidr in cidrs:
            status, cidr_hosts = query_shodan_cidr(cidr, api_key)
            net = ipaddress.ip_network(cidr, strict=False)
            if status == 200:
                results.update(cidr_hosts)
                for ip in net:
                    covered_ips.add(str(ip))
                time.sleep(1.1)
            else:
                print(
                    f"Warning: Shodan search for {cidr} returned HTTP {status} "
                    f"(your API plan may not support 'net:' filters). Falling back to per-IP lookups.",
                    file=sys.stderr,
                )
                for ip in net:
                    fallback_ips.append(str(ip))

        remaining_ips = [ip for ip in ips if ip not in covered_ips]
        for ip in fallback_ips:
            if ip not in remaining_ips and ip not in covered_ips:
                remaining_ips.append(ip)

        # Query remaining individual IPs via Shodan host endpoint
        use_internetdb_fallback = False
        for idx, ip in enumerate(remaining_ips):
            if use_internetdb_fallback:
                break
            status, host_info = query_shodan_host(ip, api_key)
            if status in (401, 403):
                print(
                    f"Warning: Shodan host API returned HTTP {status}. "
                    f"Falling back to InternetDB for remaining targets.",
                    file=sys.stderr,
                )
                use_internetdb_fallback = True
                remaining_ips = remaining_ips[idx:]
                break
            if host_info:
                results[ip] = host_info
            if idx < len(remaining_ips) - 1:
                time.sleep(1.1)

        if use_internetdb_fallback:
            with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
                future_map = {executor.submit(query_internetdb, ip): ip for ip in remaining_ips}
                for future in concurrent.futures.as_completed(future_map):
                    res = future.result()
                    if res:
                        results[res["ip"]] = res
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
            future_map = {executor.submit(query_internetdb, ip): ip for ip in ips}
            for future in concurrent.futures.as_completed(future_map):
                res = future.result()
                if res:
                    results[res["ip"]] = res

    return results


def sort_hosts(results: Dict[str, dict]) -> List[dict]:
    """Return hosts sorted numerically by IP address."""
    return sorted(results.values(), key=lambda h: ipaddress.ip_address(h["ip"]))


def render_nmap_text(
    hosts: List[dict],
    total_ips: int,
    start_dt: datetime.datetime,
    elapsed: float,
    has_versions: bool,
) -> str:
    """Build standard human-readable Nmap output."""
    lines = [
        f"Starting Nmap {NMAP_SIM_VERSION} ( https://nmap.org ) at "
        f"{start_dt.strftime('%Y-%m-%d %H:%M %Z').strip()}"
    ]

    for host in hosts:
        ip = host["ip"]
        hostnames = host.get("hostnames", [])
        if hostnames:
            lines.append(f"Nmap scan report for {hostnames[0]} ({ip})")
        else:
            lines.append(f"Nmap scan report for {ip}")
        lines.append("Host is up.")
        lines.append("")

        sorted_ports = sorted(host["ports"].items(), key=lambda x: (x[0][0], x[0][1]))
        port_strs = [f"{p}/{proto}" for (p, proto), _ in sorted_ports]
        col_w = max([len("PORT")] + [len(s) for s in port_strs]) + 2

        if has_versions:
            lines.append(f"{'PORT':<{col_w}}{'STATE':<8}{'SERVICE':<16}VERSION")
        else:
            lines.append(f"{'PORT':<{col_w}}{'STATE':<8}SERVICE")

        for (port, proto), info in sorted_ports:
            port_label = f"{port}/{proto}"
            service = info["service"]
            if has_versions:
                ver = f"{info['product']} {info['version']}".strip()
                lines.append(f"{port_label:<{col_w}}{'open':<8}{service:<16}{ver}".rstrip())
            else:
                lines.append(f"{port_label:<{col_w}}{'open':<8}{service}")
        lines.append("")

    up_count = len(hosts)
    host_word = "host" if up_count == 1 else "hosts"
    ip_word = "IP address" if total_ips == 1 else "IP addresses"
    lines.append(
        f"Nmap done: {total_ips} {ip_word} ({up_count} {host_word} up) "
        f"scanned in {elapsed:.2f} seconds"
    )
    return "\n".join(lines) + "\n"


def render_gnmap(
    hosts: List[dict],
    total_ips: int,
    start_dt: datetime.datetime,
    end_dt: datetime.datetime,
    elapsed: float,
    cmd_args: str,
) -> str:
    """Build Nmap grepable (.gnmap) output."""
    lines = [
        f"# Nmap {NMAP_SIM_VERSION} scan initiated {start_dt.strftime('%a %b %d %H:%M:%S %Y')} "
        f"as: {cmd_args}"
    ]

    for host in hosts:
        ip = host["ip"]
        hostname = host["hostnames"][0] if host.get("hostnames") else ""
        lines.append(f"Host: {ip} ({hostname})\tStatus: Up")

        sorted_ports = sorted(host["ports"].items(), key=lambda x: (x[0][0], x[0][1]))
        port_entries = []
        for (port, proto), info in sorted_ports:
            service = clean_gnmap_str(info["service"])
            ver = clean_gnmap_str(f"{info['product']} {info['version']}".strip())
            port_entries.append(f"{port}/open/{proto}//{service}//{ver}/")

        lines.append(f"Host: {ip} ({hostname})\tPorts: {', '.join(port_entries)}")

    up_count = len(hosts)
    host_word = "host" if up_count == 1 else "hosts"
    ip_word = "IP address" if total_ips == 1 else "IP addresses"
    lines.append(
        f"# Nmap done at {end_dt.strftime('%a %b %d %H:%M:%S %Y')} -- "
        f"{total_ips} {ip_word} ({up_count} {host_word} up) scanned in {elapsed:.2f} seconds"
    )
    return "\n".join(lines) + "\n"


def render_xml(
    hosts: List[dict],
    total_ips: int,
    start_ts: int,
    end_ts: int,
    start_dt: datetime.datetime,
    end_dt: datetime.datetime,
    elapsed: float,
    cmd_args: str,
) -> str:
    """Build Nmap XML (.xml) output."""
    root = ET.Element(
        "nmaprun",
        {
            "scanner": "nmap",
            "args": clean_xml_str(cmd_args),
            "start": str(start_ts),
            "startstr": start_dt.strftime("%a %b %d %H:%M:%S %Y"),
            "version": NMAP_SIM_VERSION,
            "xmloutputversion": "1.05",
        },
    )

    ET.SubElement(
        root,
        "scaninfo",
        {"type": "passive", "protocol": "tcp", "numservices": "0", "services": ""},
    )
    ET.SubElement(root, "verbose", {"level": "0"})
    ET.SubElement(root, "debugging", {"level": "0"})

    for host in hosts:
        host_el = ET.SubElement(
            root, "host", {"starttime": str(start_ts), "endtime": str(end_ts)}
        )
        ET.SubElement(
            host_el,
            "status",
            {"state": "up", "reason": "shodan-passive", "reason_ttl": "0"},
        )

        addr_type = "ipv6" if ":" in host["ip"] else "ipv4"
        ET.SubElement(host_el, "address", {"addr": host["ip"], "addrtype": addr_type})

        hostnames_el = ET.SubElement(host_el, "hostnames")
        for hn in host.get("hostnames", []):
            ET.SubElement(
                hostnames_el, "hostname", {"name": clean_xml_str(hn), "type": "PTR"}
            )

        ports_el = ET.SubElement(host_el, "ports")
        sorted_ports = sorted(host["ports"].items(), key=lambda x: (x[0][0], x[0][1]))
        for (port, proto), info in sorted_ports:
            port_el = ET.SubElement(
                ports_el, "port", {"protocol": proto, "portid": str(port)}
            )
            ET.SubElement(
                port_el,
                "state",
                {"state": "open", "reason": "shodan-passive", "reason_ttl": "0"},
            )
            svc_attrs = {
                "name": clean_xml_str(info["service"]),
                "method": "shodan",
                "conf": "10",
            }
            if info["product"]:
                svc_attrs["product"] = clean_xml_str(info["product"])
            if info["version"]:
                svc_attrs["version"] = clean_xml_str(info["version"])
            ET.SubElement(port_el, "service", svc_attrs)

    up_count = len(hosts)
    down_count = max(0, total_ips - up_count)
    host_word = "host" if up_count == 1 else "hosts"
    ip_word = "IP address" if total_ips == 1 else "IP addresses"
    summary = (
        f"Nmap done at {end_dt.strftime('%a %b %d %H:%M:%S %Y')}; "
        f"{total_ips} {ip_word} ({up_count} {host_word} up) scanned in {elapsed:.2f} seconds"
    )

    runstats = ET.SubElement(root, "runstats")
    ET.SubElement(
        runstats,
        "finished",
        {
            "time": str(end_ts),
            "timestr": end_dt.strftime("%a %b %d %H:%M:%S %Y"),
            "elapsed": f"{elapsed:.2f}",
            "summary": summary,
            "exit": "success",
        },
    )
    ET.SubElement(
        runstats,
        "hosts",
        {"up": str(up_count), "down": str(down_count), "total": str(total_ips)},
    )

    if hasattr(ET, "indent"):
        ET.indent(root, space="  ")

    xml_body = ET.tostring(root, encoding="unicode")
    return f'<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE nmaprun>\n{xml_body}\n'


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Passive Nmap-style port monitor using Shodan API or InternetDB."
    )
    parser.add_argument(
        "targets",
        nargs="*",
        help="Target IPs, CIDRs (e.g. 8.8.8.0/24), or hostnames.",
    )
    parser.add_argument(
        "-iL",
        dest="input_file",
        help="Read targets from a file (one IP/CIDR/hostname per line).",
    )
    parser.add_argument(
        "-oA",
        dest="output_base",
        help="Output filename prefix for .nmap, .xml, and .gnmap (defaults to timestamped name).",
    )
    parser.add_argument(
        "-k",
        "--api-key",
        dest="api_key",
        default=os.environ.get("SHODAN_API_KEY"),
        help="Shodan API key (defaults to SHODAN_API_KEY env var; uses InternetDB if omitted).",
    )
    parser.add_argument(
        "-t",
        "--threads",
        type=int,
        default=10,
        help="Concurrent threads for InternetDB lookups (default: 10).",
    )

    args = parser.parse_args()

    raw_targets = list(args.targets)
    if args.input_file:
        try:
            with open(args.input_file, "r", encoding="utf-8") as fh:
                raw_targets.extend(fh.readlines())
        except OSError as err:
            print(f"Error reading target file '{args.input_file}': {err}", file=sys.stderr)
            sys.exit(1)

    if not raw_targets:
        parser.print_help()
        sys.exit(1)

    ips, cidrs = parse_targets(raw_targets)
    if not ips:
        print("Error: No valid targets provided.", file=sys.stderr)
        sys.exit(1)

    start_mono = time.monotonic()
    start_dt = datetime.datetime.now().astimezone()
    start_ts = int(start_dt.timestamp())

    results = collect_results(ips, cidrs, args.api_key, args.threads)
    sorted_hosts = sort_hosts(results)

    end_dt = datetime.datetime.now().astimezone()
    end_ts = int(end_dt.timestamp())
    elapsed = time.monotonic() - start_mono

    cmd_args = " ".join(sys.argv)
    has_versions = bool(args.api_key) and any(
        info["product"] or info["version"]
        for host in sorted_hosts
        for info in host["ports"].values()
    )

    nmap_out = render_nmap_text(sorted_hosts, len(ips), start_dt, elapsed, has_versions)
    gnmap_out = render_gnmap(sorted_hosts, len(ips), start_dt, end_dt, elapsed, cmd_args)
    xml_out = render_xml(
        sorted_hosts, len(ips), start_ts, end_ts, start_dt, end_dt, elapsed, cmd_args
    )

    # Print standard Nmap output to stdout
    sys.stdout.write(nmap_out)

    # Write .nmap, .xml, and .gnmap files
    base_name = args.output_base or f"shodan_scan_{start_dt.strftime('%Y%m%d_%H%M%S')}"
    for ext, content in ((".nmap", nmap_out), (".gnmap", gnmap_out), (".xml", xml_out)):
        path = f"{base_name}{ext}"
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)


if __name__ == "__main__":
    main()
