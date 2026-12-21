# nullmap

**Zero packets sent. Full Nmap output.**

`nullmap` is a passive, Nmap-style port monitor powered by Shodan and Shodan's free InternetDB. It lets you monitor your external IP addresses and subnets for open ports without ever sending a probe across the wire—while outputting standard Nmap terminal results alongside `.nmap`, `.xml`, and `.gnmap` files.

## Features

* **Completely Passive:** Queries Shodan/InternetDB instead of actively scanning targets.
* **Zero Dependencies:** Built entirely with the Python 3 standard library.
* **Nmap-Compatible Outputs:** Prints standard Nmap output to `stdout` and automatically writes `.nmap`, `.xml`, and `.gnmap` files.
* **Flexible Data Sources:** Uses the full Shodan API (including `net:<cidr>` queries, transport protocols, and service versions) when an API key is provided, and seamlessly falls back to Shodan's free InternetDB when no key is supplied.
* **Diff-Ready:** Generates valid Nmap XML so you can track perimeter changes over time using `ndiff`.

## Installation

1. Save the script as `nullmap.py` and make it executable:

   ```bash
   chmod +x nullmap.py
   ```

2. *(Optional)* Link it into your `PATH` so you can invoke it like `nmap`:

   ```bash
   sudo ln -s "$(pwd)/nullmap.py" /usr/local/bin/nullmap
   ```

## Usage

### Basic subnet lookup (InternetDB, no API key)

```bash
nullmap 8.8.8.0/24
```

Prints Nmap-formatted results to the terminal and creates `shodan_scan_<timestamp>.nmap`, `.xml`, and `.gnmap` in the current directory.

### Custom output prefix and Shodan API key

```bash
nullmap 8.8.8.0/24 -oA external_perimeter -k YOUR_SHODAN_API_KEY
```

### Monitor a list of external IPs/CIDRs from a file

```bash
export SHODAN_API_KEY="YOUR_SHODAN_API_KEY"
nullmap -iL external_ips.txt -oA daily_check
```

## CLI Options

| Flag | Description |
| :--- | :--- |
| `targets` | One or more IP addresses, CIDRs (e.g. `8.8.8.0/24`), or hostnames. |
| `-iL <file>` | Read targets from a file (one IP, CIDR, or hostname per line). |
| `-oA <prefix>` | Output filename prefix for `.nmap`, `.xml`, and `.gnmap` files. Defaults to `shodan_scan_<timestamp>`. |
| `-k, --api-key <key>` | Shodan API key. Defaults to the `SHODAN_API_KEY` environment variable; uses InternetDB if omitted. |
| `-t, --threads <num>` | Number of concurrent threads for InternetDB lookups (default: `10`). |

## Tracking Changes with `ndiff`

Because `nullmap` writes standard Nmap XML, you can schedule daily runs (e.g., via `cron`) and diff them to alert on newly exposed ports:

```bash
ndiff yesterday.xml today.xml
```

## Notes

* **InternetDB vs. Shodan API:** InternetDB only returns open port numbers and hostnames, so ports are labeled as `tcp` and service names are resolved locally via your system's services database. Providing a paid Shodan API key enables faster `net:<cidr>` queries, accurate `tcp`/`udp` transport labels, and product/version banners.
* **Free Shodan Accounts:** Free Shodan API keys do not support the `net:` search filter. If the API returns HTTP `401` or `403`, `nullmap` logs a warning to `stderr` and automatically falls back so scheduled monitoring jobs do not fail silently.