# Async TCP Port Scanner

A fast, flexible, and modern Python port scanner for cybersecurity assessments. Supports scanning single hosts, multiple hosts, or entire subnets with advanced options.

## Features

- Scan single/multiple hosts or IPv4 CIDR ranges
- Port input supports ranges and lists (e.g., `1-1024,80,443,8080`)
- Fast asyncio-based connect scan with configurable concurrency & timeouts
- Optional banner grabbing for service detection
- Output results to JSON file
- Scan summary and error handling

## Usage

### Basic Scan

```
python portScanner.py --targets 192.0.2.10 --ports 1-1024
```

### Multiple Hosts

```
python portScanner.py --targets host1.com,host2.com --ports 80,443 --banner
```

### Subnet Scan with Top 100 Ports and JSON Output

```
python portScanner.py --targets 10.0.0.0/24 --ports top100 --json results.json
```

### Custom Concurrency and Timeout

```
python portScanner.py --targets scanme.nmap.org --ports 22,80,443,8080 -c 1000 -t 0.5
```

## Arguments

- `--targets` : Comma-separated hosts, IPs, or CIDR blocks (required)
- `--ports` : Ports to scan (e.g., `1-1024,80,443` or `top100`)
- `-c`, `--concurrency` : Max concurrent connections (default: 500)
- `-t`, `--timeout` : Per-connection timeout in seconds (default: 1.5)
- `--banner` : Attempt simple banner grab on open ports
- `--json` : Write results to JSON file

## Example Output

```
[INFO] Scanning 1 target(s) on 1005 port(s)...

Host: 127.0.0.1
  PORT     STATE  SERVICE        BANNER
  ----------------------------------------------------------------------
  135/tcp  open   msrpc
  445/tcp  open   microsoft-ds

========================== SCAN SUMMARY ==========================
 Targets scanned : 1
 Total ports     : 1005
 Open ports      : 2
 Elapsed time    : 4.57 seconds
```

## Notes

- Only scan systems you own or have explicit permission to test.
- For large scans, increase concurrency and lower timeout for speed.
