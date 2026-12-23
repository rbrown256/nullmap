#!/usr/bin/env python3
"""nullmap: passive Nmap-style port scanner powered by Shodan and InternetDB."""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime
import ipaddress
import itertools
import json
import os
import re
import shlex
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

VERSION = "1.0.0"
NMAP_COMPAT_VERSION = "7.95"
INTERNETDB_URL = "https://internetdb.shodan.io/{ip}"
SHODAN_HOST_URL = "https://api.shodan.io/shodan/host/{ip}?key={key}"
OCTET_PART_RE = re.compile(r"^(\*|\d+(?:-\d+)?)(?:,(\*|\d+(?:-\d+)?))*$")


def expand_octet_part(part: str) -> list[int] | None:
    """Expand a single Nmap-style IPv4 octet specification into sorted integers."""
    if not OCTET_PART_RE.match(part):
        return None

    values: list[int] = []
    seen: set[int] = set()
    for token in part.split(","):
        if token == "*":
            rng = range(0, 256)
        elif "-" in token:
            start_s, end_s = token.split("-", 1)
            start, end = int(start_s), int(end_s)
            if not (0 <= start <= end <= 255):
                return None
            rng = range(start, end + 1)
        else:
            val = int(token)
            if not (0 <= val <= 255):
                return None
            rng = (val,)

        for num in rng:
            if num not in seen:
                seen.add(num)
                values.append(num)

    return values


def expand_nmap_range(spec: str) -> list[str] | None:
    """Expand an Nmap-style IPv4 octet range (e.g. 8.8.8.8-9 or 10.0.1-2.1,5)."""
    parts = spec.split(".")
    if len(parts) != 4:
        return None

    expanded_parts: list[list[int]] = []
    for part in parts:
        vals = expand_octet_part(part)
        if vals is None:
            return None
        expanded_parts.append(vals)

    return [
        f"{a}.{b}.{c}.{d}"
        for a, b, c, d in itertools.product(*expanded_parts)
    ]


def resolve_hostname_all_ipv4(hostname: str) -> list[str]:
    """Resolve a hostname to all unique IPv4 addresses returned by DNS."""
    try:
        infos = socket.getaddrinfo(
            hostname, None, family=socket.AF_INET, type=socket.SOCK_STREAM
        )
    except socket.gaierror:
        return []
    return list(dict.fromkeys(info[4][0] for info in infos))


def parse_targets(
    raw_targets: list[str],
) -> tuple[list[str], dict[str, str]]:
    """Expand IPs, CIDRs, Nmap-style octet ranges, and hostnames into unique IPv4 targets."""
    targets: list[str] = []
    seen_ips: set[str] = set()
    hostnames: dict[str, str] = {}

    def register_ip(ip_str: str, hostname: str | None = None) -> None:
        if ip_str not in seen_ips:
            seen_ips.add(ip_str)
            targets.append(ip_str)
        if hostname:
            hostnames.setdefault(ip_str, hostname)

    for raw in raw_targets:
        spec = raw.strip()
        if not spec:
            continue

        # Single IP address
        try:
            addr = ipaddress.ip_address(spec)
            if isinstance(addr, ipaddress.IPv4Address):
                register_ip(str(addr))
            else:
                print(
                    f"Warning: skipping IPv6 target '{spec}' (IPv4 only).",
                    file=sys.stderr,
                )
            continue
        except ValueError:
            pass

        # CIDR block
        if "/" in spec:
            try:
                network = ipaddress.ip_network(spec, strict=False)
                if not isinstance(network, ipaddress.IPv4Network):
                    print(
                        f"Warning: skipping IPv6 CIDR '{spec}' (IPv4 only).",
                        file=sys.stderr,
                    )
                    continue
                ip_iter = network.hosts() if network.prefixlen < 31 else network
                for ip_obj in ip_iter:
                    register_ip(str(ip_obj))
                continue
            except ValueError:
                pass

        # Nmap-style octet range
        range_ips = expand_nmap_range(spec)
        if range_ips is not None:
            for ip_str in range_ips:
                register_ip(ip_str)
            continue

        # Hostname resolution (all IPv4 A records)
        resolved_ips = resolve_hostname_all_ipv4(spec)
        if not resolved_ips:
            print(f"Warning: could not resolve hostname '{spec}'.", file=sys.stderr)
            continue
        for ip_str in resolved_ips:
            register_ip(ip_str, hostname=spec)

    return targets, hostnames


def load_targets_from_file(path: Path) -> list[str]:
    """Read whitespace-separated targets from a file, ignoring # comments."""
    loaded: list[str] = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            cleaned = line.split("#", 1)[0].strip()
            if cleaned:
                loaded.extend(cleaned.split())
    return loaded


def guess_service_name(port: int, protocol: str = "tcp") -> str:
    """Resolve a standard service name for a port using the system services table."""
    try:
        return socket.getservbyport(port, protocol)
    except OSError:
        return "unknown"


def http_get_json(
    url: str,
    timeout: float = 15.0,
    retries: int = 2,
) -> tuple[int, dict[str, Any] | None]:
    """Perform an HTTP GET request returning (status_code, parsed_json)."""
    headers = {
        "User-Agent": f"nullmap/{VERSION}",
        "Accept": "application/json",
    }

    for attempt in range(retries + 1):
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                status = resp.getcode() or 200
                body = resp.read().decode("utf-8", errors="replace")
                try:
                    payload = json.loads(body)
                except json.JSONDecodeError:
                    if attempt < retries:
                        time.sleep(1.0 * (attempt + 1))
                        continue
                    return 0, None
                return status, payload if isinstance(payload, dict) else None
        except urllib.error.HTTPError as exc:
            status = exc.code
            body = exc.read().decode("utf-8", errors="replace")
            payload: dict[str, Any] | None = None
            try:
                parsed = json.loads(body)
                if isinstance(parsed, dict):
                    payload = parsed
            except json.JSONDecodeError:
                pass

            if status == 429 and attempt < retries:
                time.sleep(1.5 * (attempt + 1))
                continue
            if 500 <= status < 600 and attempt < retries:
                time.sleep(1.0 * (attempt + 1))
                continue
            return status, payload
        except (urllib.error.URLError, TimeoutError, OSError):
            if attempt < retries:
                time.sleep(1.0 * (attempt + 1))
                continue
            return 0, None

    return 0, None


def query_internetdb(ip: str, timeout: float = 15.0) -> dict[str, Any] | None:
    """Query Shodan InternetDB for a single IPv4 address."""
    url = INTERNETDB_URL.format(ip=urllib.parse.quote(ip, safe=""))
    status, data = http_get_json(url, timeout=timeout)
    if status != 200 or not data:
        return None

    ports = sorted(
        {int(p) for p in data.get("ports", []) if isinstance(p, int) or str(p).isdigit()}
    )
    services = [
        {
            "port": port,
            "protocol": "tcp",
            "state": "open",
            "service": guess_service_name(port, "tcp"),
            "product": "",
            "version": "",
        }
        for port in ports
    ]

    return {
        "ip": ip,
        "source": "internetdb",
        "hostnames": [str(h) for h in data.get("hostnames", []) if h],
        "services": services,
        "cpes": [str(c) for c in data.get("cpes", []) if c],
        "tags": [str(t) for t in data.get("tags", []) if t],
        "vulns": sorted({str(v) for v in data.get("vulns", []) if v}),
        "org": "",
        "os": "",
    }


def query_shodan_host(
    ip: str,
    api_key: str,
    timeout: float = 15.0,
) -> tuple[int, dict[str, Any] | None]:
    """Query the authenticated Shodan host API for a single IPv4 address."""
    url = SHODAN_HOST_URL.format(
        ip=urllib.parse.quote(ip, safe=""),
        key=urllib.parse.quote(api_key, safe=""),
    )
    status, data = http_get_json(url, timeout=timeout)
    if status != 200 or not data:
        return status, None

    if "error" in data and "data" not in data and "ports" not in data:
        return 401, None

    service_map: dict[tuple[int, str], dict[str, Any]] = {}
    cpes: set[str] = set()
    vulns: set[str] = set()

    raw_vulns = data.get("vulns")
    if isinstance(raw_vulns, dict):
        vulns.update(str(v) for v in raw_vulns.keys())
    elif isinstance(raw_vulns, list):
        vulns.update(str(v) for v in raw_vulns if v)

    for entry in data.get("data", []):
        if not isinstance(entry, dict):
            continue
        port_raw = entry.get("port")
        if port_raw is None:
            continue
        try:
            port = int(port_raw)
        except (TypeError, ValueError):
            continue

        proto = str(entry.get("transport") or "tcp").lower()
        shodan_meta = entry.get("_shodan") if isinstance(entry.get("_shodan"), dict) else {}
        module_name = str(shodan_meta.get("module") or "")
        service_name = guess_service_name(port, proto)
        if service_name == "unknown" and module_name:
            service_name = module_name.split("-", 1)[0]

        product = str(entry.get("product") or "").strip()
        version = str(entry.get("version") or "").strip()

        key = (port, proto)
        existing = service_map.get(key)
        if existing is None or (not existing["product"] and product):
            service_map[key] = {
                "port": port,
                "protocol": proto,
                "state": "open",
                "service": service_name,
                "product": product,
                "version": version,
            }

        for cpe_field in ("cpe23", "cpe"):
            raw_cpes = entry.get(cpe_field)
            if isinstance(raw_cpes, list):
                cpes.update(str(c) for c in raw_cpes if c)

        entry_vulns = entry.get("vulns")
        if isinstance(entry_vulns, dict):
            vulns.update(str(v) for v in entry_vulns.keys())
        elif isinstance(entry_vulns, list):
            vulns.update(str(v) for v in entry_vulns if v)

    for port_raw in data.get("ports", []):
        try:
            port = int(port_raw)
        except (TypeError, ValueError):
            continue
        if not any(existing_port == port for existing_port, _ in service_map):
            service_map[(port, "tcp")] = {
                "port": port,
                "protocol": "tcp",
                "state": "open",
                "service": guess_service_name(port, "tcp"),
                "product": "",
                "version": "",
            }

    services = [service_map[k] for k in sorted(service_map.keys())]

    return 200, {
        "ip": ip,
        "source": "shodan",
        "hostnames": [str(h) for h in data.get("hostnames", []) if h],
        "services": services,
        "cpes": sorted(cpes),
        "tags": [str(t) for t in data.get("tags", []) if t],
        "vulns": sorted(vulns),
        "org": str(data.get("org") or "").strip(),
        "os": str(data.get("os") or "").strip(),
    }


def collect_results(
    targets: list[str],
    api_key: str | None,
    threads: int,
    timeout: float,
) -> dict[str, dict[str, Any]]:
    """Query Shodan host API (if keyed) with automatic fallback to InternetDB."""
    results: dict[str, dict[str, Any]] = {}
    remaining_ips = list(targets)
    use_internetdb_fallback = not bool(api_key)

    if api_key:
        for idx, ip in enumerate(remaining_ips):
            status, host_info = query_shodan_host(ip, api_key, timeout=timeout)
            if status in (401, 403):
                print(
                    f"Warning: Shodan host API returned HTTP {status}. "
                    f"Falling back to InternetDB for remaining targets.",
                    file=sys.stderr,
                )
                use_internetdb_fallback = True
                remaining_ips = remaining_ips[idx:]
                break
            elif status not in (200, 404):
                print(
                    f"Warning: Shodan host API returned HTTP {status} for {ip}.",
                    file=sys.stderr,
                )
            if host_info:
                results[ip] = host_info

    if use_internetdb_fallback and remaining_ips:
        worker_count = max(1, min(threads, len(remaining_ips)))
        with concurrent.futures.ThreadPoolExecutor(max_workers=worker_count) as pool:
            future_map = {
                pool.submit(query_internetdb, ip, timeout): ip
                for ip in remaining_ips
            }
            for future in concurrent.futures.as_completed(future_map):
                ip = future_map[future]
                try:
                    host_info = future.result()
                except Exception as exc:
                    print(
                        f"Warning: InternetDB lookup failed for {ip}: {exc}",
                        file=sys.stderr,
                    )
                    continue
                if host_info:
                    results[ip] = host_info

    return results


def get_display_hostname(
    ip: str,
    input_hostnames: dict[str, str],
    host_info: dict[str, Any] | None = None,
) -> str:
    """Return the preferred hostname to show alongside an IP address."""
    if ip in input_hostnames:
        return input_hostnames[ip]
    if host_info:
        api_hosts = host_info.get("hostnames", [])
        if api_hosts:
            return api_hosts[0]
    return ""


def format_normal(
    targets: list[str],
    results: dict[str, dict[str, Any]],
    input_hostnames: dict[str, str],
    start_dt: datetime.datetime,
    elapsed: float,
    no_port_scan: bool = False,
    list_scan: bool = False,
    verbose: bool = False,
) -> str:
    """Render Nmap-compatible normal (.nmap) output."""
    start_str = start_dt.strftime("%Y-%m-%d %H:%M UTC")
    mode_label = "nullmap list scan" if list_scan else "nullmap passive mode"
    lines = [
        f"Starting Nmap {NMAP_COMPAT_VERSION} ( https://nmap.org ) "
        f"[{mode_label}] at {start_str}"
    ]

    up_count = 0
    if list_scan:
        for ip in targets:
            display_host = get_display_hostname(ip, input_hostnames)
            if display_host:
                lines.append(f"Nmap scan report for {display_host} ({ip})")
            else:
                lines.append(f"Nmap scan report for {ip}")
    else:
        for ip in targets:
            host_info = results.get(ip)
            if not host_info:
                continue
            up_count += 1

            display_host = get_display_hostname(ip, input_hostnames, host_info)
            if display_host:
                lines.append(f"Nmap scan report for {display_host} ({ip})")
            else:
                lines.append(f"Nmap scan report for {ip}")
            lines.append("Host is up.")

            if not no_port_scan:
                services = host_info.get("services", [])
                if services:
                    has_versions = any(
                        svc.get("product") or svc.get("version") for svc in services
                    )
                    if has_versions:
                        lines.append(f"{'PORT':<10}{'STATE':<7}{'SERVICE':<15}VERSION")
                    else:
                        lines.append(f"{'PORT':<10}{'STATE':<7}SERVICE")

                    for svc in services:
                        port_proto = f"{svc['port']}/{svc['protocol']}"
                        state = svc.get("state", "open")
                        service = svc.get("service", "unknown")
                        ver = " ".join(
                            part for part in (svc.get("product"), svc.get("version")) if part
                        )
                        if has_versions:
                            row = f"{port_proto:<10}{state:<7}{service:<15}{ver}".rstrip()
                        else:
                            row = f"{port_proto:<10}{state:<7}{service}".rstrip()
                        lines.append(row)
                else:
                    lines.append("All queried ports are closed or not indexed.")

                if host_info.get("org"):
                    lines.append(f"Organisation: {host_info['org']}")
                if host_info.get("os"):
                    lines.append(f"OS details: {host_info['os']}")
                if verbose:
                    if host_info.get("hostnames"):
                        lines.append(f"|_Hostnames: {', '.join(host_info['hostnames'])}")
                    if host_info.get("tags"):
                        lines.append(f"|_Tags: {', '.join(host_info['tags'])}")
                    if host_info.get("cpes"):
                        lines.append(f"|_CPEs: {', '.join(host_info['cpes'])}")
                if host_info.get("vulns"):
                    lines.append(f"|_Vulns: {', '.join(host_info['vulns'])}")

            lines.append("")

    total = len(targets)
    addr_word = "IP address" if total == 1 else "IP addresses"
    host_word = "host" if up_count == 1 else "hosts"
    lines.append(
        f"Nmap done: {total} {addr_word} ({up_count} {host_word} up) "
        f"scanned in {elapsed:.2f} seconds"
    )
    return "\n".join(lines) + "\n"


def format_gnmap(
    targets: list[str],
    results: dict[str, dict[str, Any]],
    input_hostnames: dict[str, str],
    argv_str: str,
    start_dt: datetime.datetime,
    end_dt: datetime.datetime,
    elapsed: float,
    no_port_scan: bool = False,
    list_scan: bool = False,
) -> str:
    """Render Nmap-compatible greppable (.gnmap) output."""
    start_str = start_dt.strftime("%a %b %d %H:%M:%S %Y")
    end_str = end_dt.strftime("%a %b %d %H:%M:%S %Y")
    lines = [
        f"# Nmap {NMAP_COMPAT_VERSION} scan initiated {start_str} as: {argv_str}"
    ]

    up_count = 0
    if list_scan:
        for ip in targets:
            display_host = get_display_hostname(ip, input_hostnames)
            lines.append(f"Host: {ip} ({display_host})\tStatus: Unknown")
    else:
        for ip in targets:
            host_info = results.get(ip)
            if not host_info:
                continue
            up_count += 1
            display_host = get_display_hostname(ip, input_hostnames, host_info)
            lines.append(f"Host: {ip} ({display_host})\tStatus: Up")

            if not no_port_scan:
                services = host_info.get("services", [])
                if services:
                    port_entries = []
                    for svc in services:
                        ver = " ".join(
                            part for part in (svc.get("product"), svc.get("version")) if part
                        ).replace("/", "_")
                        port_entries.append(
                            f"{svc['port']}/{svc.get('state', 'open')}/"
                            f"{svc.get('protocol', 'tcp')}//{svc.get('service', 'unknown')}//{ver}/"
                        )
                    lines.append(
                        f"Host: {ip} ({display_host})\tPorts: {', '.join(port_entries)}"
                    )

    total = len(targets)
    addr_word = "IP address" if total == 1 else "IP addresses"
    host_word = "host" if up_count == 1 else "hosts"
    lines.append(
        f"# Nmap done at {end_str} -- {total} {addr_word} "
        f"({up_count} {host_word} up) scanned in {elapsed:.2f} seconds"
    )
    return "\n".join(lines) + "\n"


def format_xml(
    targets: list[str],
    results: dict[str, dict[str, Any]],
    input_hostnames: dict[str, str],
    argv_str: str,
    start_dt: datetime.datetime,
    end_dt: datetime.datetime,
    elapsed: float,
    no_port_scan: bool = False,
    list_scan: bool = False,
) -> str:
    """Render Nmap-compatible XML (.xml) output."""
    start_ts = str(int(start_dt.timestamp()))
    end_ts = str(int(end_dt.timestamp()))
    start_str = start_dt.strftime("%a %b %d %H:%M:%S %Y")
    end_str = end_dt.strftime("%a %b %d %H:%M:%S %Y")

    root = ET.Element(
        "nmaprun",
        {
            "scanner": "nmap",
            "args": argv_str,
            "start": start_ts,
            "startstr": start_str,
            "version": f"{NMAP_COMPAT_VERSION}-nullmap",
            "xmloutputversion": "1.05",
        },
    )

    if not no_port_scan and not list_scan:
        ET.SubElement(
            root,
            "scaninfo",
            {
                "type": "passive",
                "protocol": "tcp",
                "numservices": "0",
                "services": "",
            },
        )

    up_count = 0
    if list_scan:
        for ip in targets:
            host_el = ET.SubElement(root, "host")
            ET.SubElement(
                host_el,
                "status",
                {"state": "unknown", "reason": "list-scan"},
            )
            ET.SubElement(host_el, "address", {"addr": ip, "addrtype": "ipv4"})
            hostnames_el = ET.SubElement(host_el, "hostnames")
            if ip in input_hostnames:
                ET.SubElement(
                    hostnames_el,
                    "hostname",
                    {"name": input_hostnames[ip], "type": "user"},
                )
    else:
        for ip in targets:
            host_info = results.get(ip)
            if not host_info:
                continue
            up_count += 1

            host_el = ET.SubElement(root, "host")
            ET.SubElement(
                host_el,
                "status",
                {"state": "up", "reason": f"{host_info.get('source', 'shodan')}-passive"},
            )
            ET.SubElement(host_el, "address", {"addr": ip, "addrtype": "ipv4"})

            hostnames_el = ET.SubElement(host_el, "hostnames")
            seen_names: set[str] = set()
            if ip in input_hostnames:
                user_host = input_hostnames[ip]
                ET.SubElement(
                    hostnames_el, "hostname", {"name": user_host, "type": "user"}
                )
                seen_names.add(user_host)
            for ptr_name in host_info.get("hostnames", []):
                if ptr_name not in seen_names:
                    ET.SubElement(
                        hostnames_el, "hostname", {"name": ptr_name, "type": "PTR"}
                    )
                    seen_names.add(ptr_name)

            if not no_port_scan:
                ports_el = ET.SubElement(host_el, "ports")
                for svc in host_info.get("services", []):
                    port_el = ET.SubElement(
                        ports_el,
                        "port",
                        {
                            "protocol": str(svc.get("protocol", "tcp")),
                            "portid": str(svc["port"]),
                        },
                    )
                    ET.SubElement(
                        port_el,
                        "state",
                        {
                            "state": str(svc.get("state", "open")),
                            "reason": f"{host_info.get('source', 'shodan')}-passive",
                        },
                    )
                    svc_attrs = {"name": str(svc.get("service", "unknown"))}
                    if svc.get("product"):
                        svc_attrs["product"] = str(svc["product"])
                    if svc.get("version"):
                        svc_attrs["version"] = str(svc["version"])
                    ET.SubElement(port_el, "service", svc_attrs)

    total = len(targets)
    down_count = 0 if list_scan else (total - up_count)
    addr_word = "IP address" if total == 1 else "IP addresses"
    host_word = "host" if up_count == 1 else "hosts"
    summary = (
        f"Nmap done at {end_str}; {total} {addr_word} "
        f"({up_count} {host_word} up) scanned in {elapsed:.2f} seconds"
    )

    runstats_el = ET.SubElement(root, "runstats")
    ET.SubElement(
        runstats_el,
        "finished",
        {
            "time": end_ts,
            "timestr": end_str,
            "elapsed": f"{elapsed:.2f}",
            "summary": summary,
            "exit": "success",
        },
    )
    ET.SubElement(
        runstats_el,
        "hosts",
        {"up": str(up_count), "down": str(down_count), "total": str(total)},
    )

    if hasattr(ET, "indent"):
        ET.indent(root, space="  ")

    xml_body = ET.tostring(root, encoding="unicode")
    return f'<?xml version="1.0" encoding="UTF-8"?>\n{xml_body}\n'


def format_ip_list(
    targets: list[str],
    results: dict[str, dict[str, Any]],
    list_scan: bool = False,
) -> str:
    """Render a newline-delimited list of target or live IPv4 addresses."""
    ips = targets if list_scan else [ip for ip in targets if ip in results]
    return ("\n".join(ips) + "\n") if ips else ""


def build_parser() -> argparse.ArgumentParser:
    """Create the command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="nullmap",
        description=(
            "Passive Nmap-style port scanner querying Shodan InternetDB "
            "or the Shodan API without sending packets to targets."
        ),
    )
    parser.add_argument(
        "targets",
        nargs="*",
        help="Target IPv4 addresses, CIDRs, Nmap-style octet ranges, or hostnames.",
    )
    parser.add_argument(
        "-iL",
        "--input-list",
        dest="input_list",
        type=Path,
        help="Read targets from a file (one or more per line).",
    )
    parser.add_argument(
        "-k",
        "--api-key",
        dest="api_key",
        default=os.environ.get("SHODAN_API_KEY"),
        help="Shodan API key (defaults to SHODAN_API_KEY environment variable).",
    )
    parser.add_argument(
        "-t",
        "--threads",
        type=int,
        default=5,
        help="Number of concurrent threads for InternetDB queries (default: 5).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="HTTP request timeout in seconds (default: 15).",
    )
    scan_mode = parser.add_mutually_exclusive_group()
    scan_mode.add_argument(
        "-sn",
        action="store_true",
        help="Host discovery mode: query Shodan but omit port tables from output.",
    )
    scan_mode.add_argument(
        "-sL",
        dest="list_scan",
        action="store_true",
        help="List scan: expand and resolve targets locally without contacting Shodan.",
    )
    parser.add_argument(
        "--ips-only",
        action="store_true",
        help="Print only IP addresses (one per line) to stdout.",
    )
    parser.add_argument(
        "-oN",
        dest="output_normal",
        type=Path,
        help="Write scan output in normal (.nmap) format to a file.",
    )
    parser.add_argument(
        "-oX",
        dest="output_xml",
        type=Path,
        help="Write scan output in XML (.xml) format to a file.",
    )
    parser.add_argument(
        "-oG",
        dest="output_gnmap",
        type=Path,
        help="Write scan output in greppable (.gnmap) format to a file.",
    )
    parser.add_argument(
        "-oA",
        dest="output_all",
        type=Path,
        help="Write output in .nmap, .xml, and .gnmap formats using this basename.",
    )
    parser.add_argument(
        "-oI",
        dest="output_ips",
        type=Path,
        help="Write IP addresses (one per line) to a file.",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Include additional Shodan/InternetDB metadata (hostnames, tags, CPEs).",
    )
    return parser


def write_output(path: Path, content: str) -> None:
    """Create parent directories if needed and write text output to disk."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    raw_targets = list(args.targets)
    if args.input_list:
        if not args.input_list.is_file():
            print(
                f"Error: input file not found: {args.input_list}",
                file=sys.stderr,
            )
            return 1
        raw_targets.extend(load_targets_from_file(args.input_list))

    if not raw_targets:
        parser.print_usage(sys.stderr)
        print("Error: no targets specified.", file=sys.stderr)
        return 1

    targets, input_hostnames = parse_targets(raw_targets)
    if not targets:
        print("Error: no valid IPv4 targets resolved.", file=sys.stderr)
        return 1

    start_dt = datetime.datetime.now(datetime.timezone.utc)
    start_mono = time.monotonic()

    if args.list_scan:
        results: dict[str, dict[str, Any]] = {}
    else:
        results = collect_results(
            targets=targets,
            api_key=args.api_key,
            threads=args.threads,
            timeout=args.timeout,
        )

    elapsed = time.monotonic() - start_mono
    end_dt = datetime.datetime.now(datetime.timezone.utc)

    argv_tokens = sys.argv if argv is None else ["nullmap.py", *argv]
    argv_str = " ".join(shlex.quote(tok) for tok in argv_tokens)

    normal_out = format_normal(
        targets=targets,
        results=results,
        input_hostnames=input_hostnames,
        start_dt=start_dt,
        elapsed=elapsed,
        no_port_scan=args.sn,
        list_scan=args.list_scan,
        verbose=args.verbose,
    )
    ip_list_out = format_ip_list(targets, results, list_scan=args.list_scan)

    if args.ips_only:
        sys.stdout.write(ip_list_out)
    else:
        sys.stdout.write(normal_out)

    normal_path = args.output_normal
    xml_path = args.output_xml
    gnmap_path = args.output_gnmap

    if args.output_all:
        base_str = str(args.output_all)
        normal_path = normal_path or Path(f"{base_str}.nmap")
        xml_path = xml_path or Path(f"{base_str}.xml")
        gnmap_path = gnmap_path or Path(f"{base_str}.gnmap")

    if normal_path:
        write_output(normal_path, normal_out)

    if xml_path:
        xml_out = format_xml(
            targets=targets,
            results=results,
            input_hostnames=input_hostnames,
            argv_str=argv_str,
            start_dt=start_dt,
            end_dt=end_dt,
            elapsed=elapsed,
            no_port_scan=args.sn,
            list_scan=args.list_scan,
        )
        write_output(xml_path, xml_out)

    if gnmap_path:
        gnmap_out = format_gnmap(
            targets=targets,
            results=results,
            input_hostnames=input_hostnames,
            argv_str=argv_str,
            start_dt=start_dt,
            end_dt=end_dt,
            elapsed=elapsed,
            no_port_scan=args.sn,
            list_scan=args.list_scan,
        )
        write_output(gnmap_path, gnmap_out)

    if args.output_ips:
        write_output(args.output_ips, ip_list_out)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
