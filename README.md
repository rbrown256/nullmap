# nullmap

**Zero packets sent. Full Nmap output.**

`nullmap` is a passive, Nmap-style port monitor powered by Shodan and Shodan's free InternetDB. It lets you monitor your external IP addresses, subnets, and IP ranges for open ports without ever sending a probe across the wire—while outputting standard Nmap terminal results alongside `.nmap`, `.xml`, and `.gnmap` files.

## Features

* **Completely Passive:** Queries Shodan/InternetDB instead of actively scanning targets.
* **Zero Dependencies:** Built entirely with the Python 3 standard library.
* **Flexible Target Expansion:** Supports single IPs, CIDR blocks, start-to-end IP ranges (`8.8.8.1-8.8.8.50`), Nmap-style octet ranges (`8.8.8.1-50`, `8.8.8.1,4,8-12`), and hostnames. In no-API-key mode, ranges are automatically split into individual IPs and queried against InternetDB.
* **Nmap-Compatible Outputs:** Prints standard Nmap output to `stdout` and automatically writes `.nmap`, `.xml`, and `.gnmap` files.
* **IP List & Dry-Run Modes:** Use `-sn` to expand targets and print IPs without querying Shodan, or `-oI` / `--ips-only` to export live hosts for piping into other tools.
* **Flexible Data Sources:** Uses the full Shodan API (including `net:<cidr>` queries, TCP/UDP transport protocols, and service versions) when an API key is provided, and seamlessly falls back to Shodan's free InternetDB when no key is supplied.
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

### Basic subnet or range lookup (InternetDB, no API key)

```bash
nullmap 8.8.8.0/24
nullmap 8.8.8.1-50
nullmap 8.8.8.1-8.8.8.50
```

Splits the target range into individual IPs, queries InternetDB, prints Nmap-formatted results to the terminal, and creates `shodan_scan_<timestamp>.nmap`, `.xml`, and `.gnmap` in the current directory.

### Expand targets and output IPs only (no Shodan queries)

```bash
nullmap -sn 8.8.8.0/24 1.1.1.1-5
```

Expands all ranges and prints the resulting IPs one per line to `stdout` without contacting Shodan or writing scan files. Add `-oI` to save them directly to a file:

```bash
nullmap -sn 8.8.8.0/24 -oI expanded_targets.txt
```

### Custom output prefix, live IP list, and Shodan API key

```bash
nullmap 8.8.8.0/24 -oA external_perimeter -oI live_hosts.txt -k YOUR_SHODAN_API_KEY
```

### Monitor a list of external IPs/CIDRs/ranges from a file

```bash
export SHODAN_API_KEY="YOUR_SHODAN_API_KEY"
nullmap -iL external_ips.txt -oA daily_check
```

## CLI Options

| Flag | Description |
| :--- | :--- |
| `targets` | One or more IPs, CIDRs (`8.8.8.0/24`), start-end ranges (`8.8.8.1-8.8.8.50`), Nmap octet ranges (`8.8.8.1-50`), or hostnames. |
| `-iL <file>` | Read targets from a file (whitespace or newline separated; `#` comments ignored). |
| `-sn` | Expand targets and output IPs only without querying Shodan or InternetDB. |
| `-oA <prefix>` | Output filename prefix for `.nmap`, `.xml`, and `.gnmap` files. Defaults to `shodan_scan_<timestamp>`. |
| `-oI, --output-ips <file>` | Write IP addresses (one per line) to a file (expanded targets with `-sn`, live hosts otherwise). |
| `--ips-only` | Print only live IP addresses to `stdout` instead of full Nmap output (still writes `.nmap`, `.xml`, and `.gnmap` files). |
| `-k, --api-key <key>` | Shodan API key. Defaults to the `SHODAN_API_KEY` environment variable; uses InternetDB if omitted. |
| `-t, --threads <num>` | Number of concurrent threads for InternetDB lookups (default: `10`). |

## Tracking Changes with `ndiff`

Because `nullmap` writes standard Nmap XML, you can schedule daily runs (e.g., via `cron`) and diff them to alert on newly exposed ports:

```bash
ndiff yesterday.xml today.xml
```

## Notes

* **InternetDB vs. Shodan API (and UDP):** InternetDB only returns open port numbers and hostnames with no transport field, so all InternetDB ports are labeled as `tcp` and service names are resolved locally. Providing a paid Shodan API key enables faster `net:<cidr>` queries, accurate `tcp`/`udp` transport labels, and product/version banners.
* **Free Shodan Accounts:** Free Shodan API keys do not support the `net:` search filter. If the API returns HTTP `401` or `403`, `nullmap` logs a warning to `stderr` and automatically falls back to InternetDB so scheduled monitoring jobs do not fail silently.
* **Rate Limiting on Large Ranges:** Shodan API calls are proactively paced at \~1 request/second. InternetDB lookups run concurrently via `-t`; for ranges larger than a `/24`, consider lowering concurrency (e.g. `-t 2`) to avoid triggering temporary upstream rate limits.