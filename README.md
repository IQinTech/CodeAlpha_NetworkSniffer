# 🔍 Task 1: Basic Network Sniffer
**CodeAlpha Cybersecurity Internship**

## Overview
A Python-based network packet sniffer built with **Scapy** that captures live network traffic, dissects packets, and displays structured, colour-coded output in real time.

---

## Features
| Feature | Details |
|---|---|
| Protocol support | TCP, UDP, ICMP, ARP, DNS, HTTP |
| Payload preview | UTF-8 decoded first 60 bytes of raw payloads |
| HTTP layer | Detects & prints HTTP method, host, path / response status |
| DNS layer | Decodes DNS queries and replies |
| PCAP export | Save captured packets with `-o output.pcap` |
| BPF filter | Standard Berkeley Packet Filter syntax via `-f` |
| Capture summary | Per-protocol packet counts at exit |

---

## Requirements
```bash
pip install scapy
```
> **Linux**: also install `libpcap-dev`
> ```bash
> sudo apt install libpcap-dev
> ```

---

## Usage
```bash
# Must be run with root/admin privileges

# Capture all traffic on default interface (unlimited)
sudo python3 network_sniffer.py

# Capture on specific interface
sudo python3 network_sniffer.py -i eth0

# Capture only HTTP traffic (port 80)
sudo python3 network_sniffer.py -f "tcp port 80"

# Capture 100 packets then stop
sudo python3 network_sniffer.py -c 100

# Auto-stop after 30 seconds
sudo python3 network_sniffer.py -t 30

# Save capture to pcap file (open in Wireshark)
sudo python3 network_sniffer.py -o capture.pcap

# Combined example
sudo python3 network_sniffer.py -i eth0 -f "not arp" -c 200 -o capture.pcap
```

### Arguments
| Flag | Description |
|------|-------------|
| `-i / --iface` | Network interface to sniff on (default: auto) |
| `-c / --count` | Max packets to capture (0 = unlimited) |
| `-f / --filter` | BPF filter string |
| `-o / --output` | Save to `.pcap` file |
| `-t / --timeout` | Stop after N seconds |

---

## Sample Output
```
[12:34:56.789] TCP   192.168.1.5:54321 → 142.250.80.46:443  Flags=[SYN]  TTL=64  Size=74B
[12:34:56.801] TCP   142.250.80.46:443 → 192.168.1.5:54321  Flags=[SYN|ACK]  TTL=55  Size=74B
[12:34:56.801] TCP   192.168.1.5:54321 → 142.250.80.46:443  Flags=[ACK]  TTL=64  Size=66B
[12:34:57.002] UDP   192.168.1.5:51234 → 8.8.8.8:53  TTL=64  Size=73B  DNS Query: www.google.com.
[12:34:57.050] UDP   8.8.8.8:53 → 192.168.1.5:51234  TTL=56  Size=89B  DNS Reply: 142.250.80.46
[12:34:57.200] ARP   Request    192.168.1.1 → 192.168.1.5  hwsrc=aa:bb:cc:dd:ee:ff
[12:34:57.500] ICMP  Echo Request    192.168.1.5 → 8.8.8.8  TTL=64  Size=98B
```

---

## How It Works
1. **Scapy's `sniff()`** puts the NIC into promiscuous mode and captures raw packets.
2. Each packet is passed to `parse_packet()` which checks for layer presence using `haslayer()`.
3. Layers are parsed from highest (HTTP) to lowest (raw IP) to extract the most meaningful info.
4. Statistics are tracked in a `defaultdict` and printed on exit.
5. If `-o` is specified, `wrpcap()` saves the full capture in standard PCAP format.

---

## GitHub Repository Name
```
CodeAlpha_NetworkSniffer
```

