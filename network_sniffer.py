#!/usr/bin/env python3
"""
Basic Network Sniffer - CodeAlpha Cybersecurity Internship
Task 1: Capture and analyze network packets using Scapy
"""

import argparse
import datetime
import sys
from collections import defaultdict

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP, DNS, Raw, wrpcap
    from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse
except ImportError:
    print("[!] Scapy not found. Install it with: pip install scapy")
    sys.exit(1)


# ─── Statistics tracker ───────────────────────────────────────────────────────
stats = defaultdict(int)
packet_log = []

# ─── Colour helpers (terminal) ────────────────────────────────────────────────
RESET  = "\033[0m"
BOLD   = "\033[1m"
RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
BLUE   = "\033[94m"
MAGENTA = "\033[95m"

def color(text, c): return f"{c}{text}{RESET}"


# ─── Packet parser ────────────────────────────────────────────────────────────

def parse_packet(packet):
    """Extract and display meaningful information from a captured packet."""
    timestamp = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
    stats["total"] += 1

    # ── ARP ──────────────────────────────────────────────────────────────────
    if packet.haslayer(ARP):
        stats["ARP"] += 1
        arp = packet[ARP]
        op = "Request" if arp.op == 1 else "Reply"
        print(
            f"[{color(timestamp, CYAN)}] "
            f"{color('ARP', MAGENTA)} {op:7s}  "
            f"{color(arp.psrc, YELLOW)} → {color(arp.pdst, YELLOW)}  "
            f"hwsrc={arp.hwsrc}"
        )
        return

    # ── IP-based protocols ────────────────────────────────────────────────────
    if not packet.haslayer(IP):
        stats["other"] += 1
        return

    ip   = packet[IP]
    src  = ip.src
    dst  = ip.dst
    ttl  = ip.ttl
    size = len(packet)

    # ── ICMP ─────────────────────────────────────────────────────────────────
    if packet.haslayer(ICMP):
        stats["ICMP"] += 1
        icmp = packet[ICMP]
        icmp_types = {0: "Echo Reply", 8: "Echo Request", 3: "Dest Unreachable",
                      11: "Time Exceeded", 5: "Redirect"}
        icmp_name = icmp_types.get(icmp.type, f"Type {icmp.type}")
        print(
            f"[{color(timestamp, CYAN)}] "
            f"{color('ICMP', BLUE)} {icmp_name:17s}  "
            f"{color(src, GREEN)} → {color(dst, RED)}  "
            f"TTL={ttl}  Size={size}B"
        )
        return

    # ── TCP ──────────────────────────────────────────────────────────────────
    if packet.haslayer(TCP):
        stats["TCP"] += 1
        tcp = packet[TCP]
        sport, dport = tcp.sport, tcp.dport

        # Decode TCP flags
        flag_map = {"S": "SYN", "A": "ACK", "F": "FIN",
                    "R": "RST", "P": "PSH", "U": "URG"}
        raw_flags = str(tcp.flags)
        flags_str = "|".join(flag_map[f] for f in flag_map if f in raw_flags) or raw_flags

        # HTTP detection
        http_info = ""
        if packet.haslayer(HTTPRequest):
            stats["HTTP"] += 1
            req = packet[HTTPRequest]
            method = req.Method.decode(errors="replace") if req.Method else "?"
            host   = req.Host.decode(errors="replace")   if req.Host   else dst
            path   = req.Path.decode(errors="replace")   if req.Path   else "/"
            http_info = f"  → {color(f'HTTP {method} http://{host}{path}', YELLOW)}"
        elif packet.haslayer(HTTPResponse):
            stats["HTTP"] += 1
            res = packet[HTTPResponse]
            status = res.Status_Code.decode(errors="replace") if res.Status_Code else "?"
            http_info = f"  → {color(f'HTTP Response {status}', YELLOW)}"

        # DNS over TCP (rare but possible)
        dns_info = ""
        if packet.haslayer(DNS):
            stats["DNS"] += 1
            dns = packet[DNS]
            if dns.qr == 0 and dns.qd:
                dns_info = f"  DNS Query: {dns.qd.qname.decode(errors='replace')}"
            elif dns.qr == 1 and dns.an:
                dns_info = f"  DNS Reply: {dns.an.rdata}"

        # Payload preview
        payload_info = ""
        if packet.haslayer(Raw):
            raw_data = bytes(packet[Raw])[:64]
            try:
                decoded = raw_data.decode("utf-8", errors="replace").replace("\n", "\\n")
                if any(c.isprintable() and c not in "\r\n" for c in decoded):
                    payload_info = f"  Payload: \"{decoded[:60]}{'…' if len(raw_data)==64 else ''}\""
            except Exception:
                pass

        print(
            f"[{color(timestamp, CYAN)}] "
            f"{color('TCP', GREEN)}  "
            f"{color(src, GREEN)}:{sport} → {color(dst, RED)}:{dport}  "
            f"Flags=[{color(flags_str, YELLOW)}]  TTL={ttl}  Size={size}B"
            f"{http_info}{dns_info}{payload_info}"
        )
        return

    # ── UDP ──────────────────────────────────────────────────────────────────
    if packet.haslayer(UDP):
        stats["UDP"] += 1
        udp = packet[UDP]
        sport, dport = udp.sport, udp.dport

        dns_info = ""
        if packet.haslayer(DNS):
            stats["DNS"] += 1
            dns = packet[DNS]
            if dns.qr == 0 and dns.qd:
                dns_info = f"  {color('DNS Query', MAGENTA)}: {dns.qd.qname.decode(errors='replace')}"
            elif dns.qr == 1 and dns.an:
                try:
                    dns_info = f"  {color('DNS Reply', MAGENTA)}: {dns.an.rdata}"
                except Exception:
                    dns_info = "  DNS Reply"

        print(
            f"[{color(timestamp, CYAN)}] "
            f"{color('UDP', BLUE)}  "
            f"{color(src, GREEN)}:{sport} → {color(dst, RED)}:{dport}  "
            f"TTL={ttl}  Size={size}B"
            f"{dns_info}"
        )
        return

    # ── Unknown IP protocol ───────────────────────────────────────────────────
    stats["other"] += 1
    print(
        f"[{color(timestamp, CYAN)}] "
        f"{color('IP', BLUE)}   proto={ip.proto}  "
        f"{color(src, GREEN)} → {color(dst, RED)}  "
        f"Size={size}B"
    )


# ─── Summary printer ──────────────────────────────────────────────────────────

def print_summary():
    print("\n" + "═" * 55)
    print(color("  📊  CAPTURE SUMMARY", BOLD))
    print("═" * 55)
    total = stats["total"]
    print(f"  Total packets captured : {color(str(total), BOLD)}")
    print(f"  TCP                    : {stats['TCP']}")
    print(f"  UDP                    : {stats['UDP']}")
    print(f"  ICMP                   : {stats['ICMP']}")
    print(f"  ARP                    : {stats['ARP']}")
    print(f"  DNS                    : {stats['DNS']}")
    print(f"  HTTP                   : {stats['HTTP']}")
    print(f"  Other                  : {stats['other']}")
    print("═" * 55 + "\n")


# ─── Entry point ──────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="CodeAlpha — Basic Network Sniffer (Task 1)"
    )
    parser.add_argument("-i", "--iface",   default=None,   help="Network interface to sniff on (default: auto)")
    parser.add_argument("-c", "--count",   type=int, default=0, help="Number of packets to capture (0 = unlimited)")
    parser.add_argument("-f", "--filter",  default=None,   help="BPF filter string  e.g. 'tcp port 80'")
    parser.add_argument("-o", "--output",  default=None,   help="Save captured packets to .pcap file")
    parser.add_argument("-t", "--timeout", type=int, default=None, help="Stop sniffing after N seconds")
    args = parser.parse_args()

    print(color("""
   ██████╗ ██████╗ ██████╗ ███████╗ █████╗ ██╗     ██████╗ ██╗  ██╗ █████╗ 
  ██╔════╝██╔═══██╗██╔══██╗██╔════╝██╔══██╗██║    ██╔══██╗██║  ██║██╔══██╗
  ██║     ██║   ██║██║  ██║█████╗  ███████║██║    ██████╔╝███████║███████║
  ██║     ██║   ██║██║  ██║██╔══╝  ██╔══██║██║    ██╔═══╝ ██╔══██║██╔══██║
  ╚██████╗╚██████╔╝██████╔╝███████╗██║  ██║███████╗██║     ██║  ██║██║  ██║
   ╚═════╝ ╚═════╝ ╚═════╝ ╚══════╝╚═╝  ╚═╝╚══════╝╚═╝     ╚═╝  ╚═╝╚═╝  ╚═╝
                  Network Sniffer — CodeAlpha Internship Task 1
    """, CYAN))

    print(f"  Interface : {color(args.iface or 'auto-detect', YELLOW)}")
    print(f"  Filter    : {color(args.filter or 'none (all traffic)', YELLOW)}")
    print(f"  Count     : {color(str(args.count) if args.count else 'unlimited', YELLOW)}")
    print(f"  Timeout   : {color(str(args.timeout) + 's' if args.timeout else 'none', YELLOW)}")
    print(f"  Output    : {color(args.output or 'none', YELLOW)}")
    print("\n  " + color("Press Ctrl+C to stop capturing.\n", BOLD))
    print("─" * 55)

    try:
        captured = sniff(
            iface=args.iface,
            filter=args.filter,
            prn=parse_packet,
            count=args.count,
            timeout=args.timeout,
            store=True,          # store in memory so we can save to pcap
        )
    except PermissionError:
        print(color("\n[!] Permission denied. Run with sudo / administrator privileges.", RED))
        sys.exit(1)
    except KeyboardInterrupt:
        pass

    print_summary()

    if args.output and captured:
        try:
            wrpcap(args.output, captured)
            print(color(f"  [✓] Packets saved to {args.output}", GREEN))
        except Exception as e:
            print(color(f"  [!] Could not save pcap: {e}", RED))


if __name__ == "__main__":
    main()
