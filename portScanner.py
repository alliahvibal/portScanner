#!/usr/bin/env python3
"""
Async TCP Port Scanner

Features
- Scan a single host, multiple hosts, or an IPv4 CIDR (e.g., 192.168.1.0/24)
- Port input supports ranges and lists (e.g., 1-1024,80,443,8080)
- Fast asyncio-based connect scan with configurable concurrency & timeouts
- Optional banner grab (best-effort)
- Optional JSON output file

Usage examples
--------------
python portScanner.py --targets 192.168.1.10 --ports 1-1024
python portScanner.py --targets scanme.nmap.org --ports 22,80,443,8080 -c 500 -t 1.0
python portScanner.py --targets host1.com,host2.com --ports 80,443 --banner
python portScanner.py --targets 10.0.0.0/24 --ports top100 --json results.json

Note: Only scan systems you own or have explicit permission to test.
"""
from __future__ import annotations
import argparse
import asyncio
import ipaddress
import json
import socket
from typing import List, Dict, Set, Tuple, Optional

# Common TCP ports and names (subset)
COMMON_PORTS = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "domain",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    389: "ldap",
    443: "https",
    445: "microsoft-ds",
    465: "smtps",
    587: "submission",
    631: "ipp",
    636: "ldaps",
    993: "imaps",
    995: "pop3s",
    1433: "mssql",
    1521: "oracle",
    1723: "pptp",
    1883: "mqtt",
    2049: "nfs",
    2375: "docker",
    2379: "etcd",
    3000: "grafana/alt-http",
    3306: "mysql",
    3389: "rdp",
    4433: "https-alt",
    4444: "metasploit/alt",
    5432: "postgresql",
    5672: "amqp",
    5900: "vnc",
    5985: "winrm-http",
    5986: "winrm-https",
    6379: "redis",
    6443: "kube-apiserver",
    8000: "http-alt",
    8080: "http-proxy",
    8081: "http-alt",
    8443: "https-alt",
    9000: "s3/minio",
    9200: "elasticsearch",
    9300: "es-internal",
    11211: "memcached",
    27017: "mongodb",
}

# Top 100 most common TCP ports (roughly Nmap's list; trimmed)
TOP100 = [
    7, 20, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 82, 83, 88, 110, 111, 113,
    119, 123, 135, 137, 138, 139, 143, 161, 179, 199, 389, 427, 443, 445, 464,
    465, 512, 513, 514, 515, 520, 554, 587, 593, 631, 636, 873, 902, 989, 990,
    991, 992, 993, 995, 1025, 1026, 1027, 1028, 1029, 1080, 1194, 1311, 1433,
    1521, 1723, 1883, 2049, 2375, 2379, 3000, 3128, 3268, 3306, 3389, 3478, 3690,
    4444, 4567, 5000, 5060, 5222, 5432, 5544, 5671, 5672, 5900, 5985, 5986, 6000,
    6379, 6443, 6667, 7001, 7002, 7003, 8000, 8080, 8081, 8443, 9000, 9200, 9300,
    10000, 11211, 27017
]

async def tcp_connect(host: str, port: int, timeout: float) -> Tuple[bool, Optional[asyncio.StreamReader], Optional[asyncio.StreamWriter]]:
    try:
        conn = asyncio.open_connection(host=host, port=port)
        reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        return True, reader, writer
    except Exception:
        return False, None, None

async def grab_banner(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, timeout: float) -> str:
    try:
        # Send a newline to provoke banners on some services
        writer.write(b"\r\n")
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        data = await asyncio.wait_for(reader.read(128), timeout=timeout)
        banner = data.decode(errors="ignore").strip()
        return banner
    except Exception:
        return ""

def parse_ports(ports_str: str) -> List[int]:
    ports: Set[int] = set()
    if ports_str.lower() == "top100":
        return sorted(set(TOP100))
    for part in ports_str.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            start, end = int(a), int(b)
            if start > end:
                start, end = end, start
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))
    return sorted(p for p in ports if 1 <= p <= 65535)

async def resolve_target(t: str) -> List[str]:
    t = t.strip()
    if not t:
        return []
    # CIDR?
    try:
        network = ipaddress.ip_network(t, strict=False)
        return [str(ip) for ip in network.hosts()]
    except ValueError:
        pass
    # Host or IP
    try:
        # If it's already an IP, this succeeds quickly
        ipaddress.ip_address(t)
        return [t]
    except ValueError:
        # Resolve hostname
        try:
            infos = socket.getaddrinfo(t, None, proto=socket.IPPROTO_TCP)
            ips = sorted({info[4][0] for info in infos})
            return ips
        except socket.gaierror:
            return []

async def scan_host(host: str, ports: List[int], timeout: float, sem: asyncio.Semaphore, do_banner: bool) -> List[Dict]:
    results = []
    async def scan_one(port: int):
        async with sem:
            ok, reader, writer = await tcp_connect(host, port, timeout)
            if ok and writer is not None:
                banner = ""
                if do_banner and reader is not None:
                    banner = await grab_banner(reader, writer, timeout)
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass
                results.append({
                    "port": port,
                    "state": "open",
                    "service": COMMON_PORTS.get(port, "unknown"),
                    "banner": banner,
                })
    await asyncio.gather(*(scan_one(p) for p in ports))
    results.sort(key=lambda x: x["port"])
    return results

async def run_scan(targets: List[str], ports: List[int], timeout: float, concurrency: int, banner: bool) -> Dict[str, List[Dict]]:
    # Resolve all targets
    resolved_map: Dict[str, List[str]] = {}
    for t in targets:
        ips = await resolve_target(t)
        resolved_map[t] = ips

    sem = asyncio.Semaphore(concurrency)
    out: Dict[str, List[Dict]] = {}

    for t, ips in resolved_map.items():
        if not ips:
            out[t] = []
            continue
        # For hostnames with multiple IPs, scan each IP; report under each IP
        for ip in ips:
            host_results = await scan_host(ip, ports, timeout, sem, banner)
            out[ip] = host_results
    return out

def print_table(results: Dict[str, List[Dict]]):
    for host, entries in results.items():
        print(f"\nHost: {host}")
        if not entries:
            print("  No open TCP ports found (or host unresolved/unreachable).")
            continue
        print("  PORT     STATE  SERVICE        BANNER")
        print("  " + "-" * 70)
        for e in entries:
            port = f"{e['port']}/tcp"
            state = e['state']
            svc = (e['service'] or "").ljust(12)[:12]
            banner = (e['banner'] or "").replace("\n", " ")
            if len(banner) > 60:
                banner = banner[:57] + "..."
            print(f"  {port:<8} {state:<6} {svc:<12} {banner}")

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Fast asyncio TCP port scanner")
    p.add_argument("--targets", required=True, help="Comma-separated hosts, IPs, or CIDR blocks")
    p.add_argument("--ports", default="top100", help="Ports (e.g., 1-1024,80,443 or 'top100')")
    p.add_argument("-t", "--timeout", type=float, default=1.5, help="Per-connection timeout (seconds)")
    p.add_argument("-c", "--concurrency", type=int, default=500, help="Max concurrent connections")
    p.add_argument("--banner", action="store_true", help="Attempt simple banner grab on open ports")
    p.add_argument("--json", help="Write results to JSON file")
    return p.parse_args()

def main():
    import time
    args = parse_args()
    targets = [t.strip() for t in args.targets.split(",") if t.strip()]
    ports = parse_ports(args.ports)
    if not ports:
        print("[ERROR] No valid ports parsed.")
        return

    print(f"\n[INFO] Scanning {len(targets)} target(s) on {len(ports)} port(s)...")
    start_time = time.time()
    try:
        results = asyncio.run(run_scan(targets, ports, args.timeout, args.concurrency, args.banner))
    except Exception as e:
        print(f"[ERROR] Scan failed: {e}")
        return
    elapsed = time.time() - start_time

    print_table(results)

    # Summary
    total_ports = sum(len(parse_ports(args.ports)) for _ in targets)
    open_ports = len([e for host in results.values() for e in host if e['state'] == 'open'])
    print("\n========================== SCAN SUMMARY ==========================")
    print(f" Targets scanned : {len(targets)}")
    print(f" Total ports     : {total_ports}")
    print(f" Open ports      : {open_ports}")
    print(f" Elapsed time    : {elapsed:.2f} seconds")
    if args.json:
        try:
            with open(args.json, "w", encoding="utf-8") as f:
                json.dump(results, f, indent=2)
            print(f"\nSaved JSON results to: {args.json}")
        except Exception as e:
            print(f"[ERROR] Could not save JSON: {e}")

if __name__ == "__main__":
    main()
