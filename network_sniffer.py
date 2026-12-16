#!/usr/bin/env python3
"""
CodeAlpha Cyber Security — Task 1: Basic Network Sniffer
Author : Muhammad Abbubakar (Rustam, Mardan, Pakistan)
Why I made it: when I started learning networks, raw packet dumps taught
me nothing. So this tool prints each packet as one readable line - who
sent it, where it is going, which protocol and ports, and a short
preview of the payload if there is one.

Safety / ethics
---------------
* Only run this on your OWN computer / home network, or a lab you own.
* Never capture traffic on a network you do not own or have written
  permission to test. Packet capture without permission can be illegal.
* This tool only *reads* packets. It never modifies, injects or forwards
  traffic, and it does not store payloads to disk by default.

Usage
-----
  # Live capture (needs admin / sudo on most systems)
  sudo python3 network_sniffer.py --count 20
  sudo python3 network_sniffer.py --iface eth0 --filter "tcp port 443" --count 50

  # No admin rights? Run the built-in demo with sample packets:
  python3 network_sniffer.py --demo

  # Analyse a saved capture file instead of live traffic:
  python3 network_sniffer.py --pcap capture.pcap
"""

import argparse
import sys
from collections import Counter
from datetime import datetime

try:
    from scapy.all import IP, TCP, UDP, ICMP, Raw, rdpcap, sniff
except ImportError:  # a clear message beats a scary traceback for beginners
    sys.exit("Scapy is not installed. Run:  pip install -r requirements.txt")


PROTOCOL_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP"}


def payload_preview(packet, limit=48):
    """Short printable preview of the payload. Deliberately never the full data."""
    if not packet.haslayer(Raw):
        return "-"
    raw = bytes(packet[Raw].load)
    text = "".join(chr(b) if 32 <= b < 127 else "." for b in raw[:limit])
    return text + ("..." if len(raw) > limit else "")


def describe(packet):
    """One packet in, one readable summary out. Returns None for non-IP packets."""
    if not packet.haslayer(IP):
        return None
    ip = packet[IP]
    proto = PROTOCOL_NAMES.get(ip.proto, str(ip.proto))
    ports = ""
    if packet.haslayer(TCP):
        ports = f"{packet[TCP].sport} -> {packet[TCP].dport}"
    elif packet.haslayer(UDP):
        ports = f"{packet[UDP].sport} -> {packet[UDP].dport}"
    return {
        "time": datetime.now().strftime("%H:%M:%S"),
        "src": ip.src,
        "dst": ip.dst,
        "proto": proto,
        "ports": ports or "-",
        "length": len(packet),
        "payload": payload_preview(packet),
    }


def print_row(row):
    print(f"{row['time']}  {row['proto']:<5} {row['src']:<16} -> {row['dst']:<16} "
          f"ports {row['ports']:<15} {row['length']:>5} B   {row['payload']}")


def print_summary(rows):
    if not rows:
        print("\nNo IP packets captured.")
        return
    counts = Counter(r["proto"] for r in rows)
    top_src = Counter(r["src"] for r in rows).most_common(3)
    print("\n" + "=" * 72)
    print(f"Capture summary — {len(rows)} packets")
    print("Protocols :", ", ".join(f"{k}={v}" for k, v in counts.most_common()))
    print("Top talkers:", ", ".join(f"{ip} ({n})" for ip, n in top_src))
    print("=" * 72)


def run_demo():
    """Built-in sample packets. I added this so students without admin
    rights can still see real output before trying live capture."""
    from scapy.all import Ether
    samples = [
        Ether() / IP(src="192.168.1.10", dst="142.250.72.14") / TCP(sport=53124, dport=443) / Raw(b"\x16\x03\x01 encrypted TLS hello"),
        Ether() / IP(src="192.168.1.10", dst="8.8.8.8") / UDP(sport=5353, dport=53) / Raw(b"DNS query: example.com"),
        Ether() / IP(src="192.168.1.1", dst="192.168.1.10") / ICMP(),
        Ether() / IP(src="192.168.1.10", dst="93.184.216.34") / TCP(sport=53130, dport=80) / Raw(b"GET / HTTP/1.1 Host: example.com"),
    ]
    print("Demo mode - sample packets, nothing is being captured live\n")
    rows = [describe(p) for p in samples]
    for row in rows:
        print_row(row)
    print_summary(rows)


def main():
    parser = argparse.ArgumentParser(description="Basic educational network sniffer (CodeAlpha Task 1)")
    parser.add_argument("--iface", help="Network interface, e.g. eth0 / wlan0 (default: auto)")
    parser.add_argument("--filter", default="", help='BPF filter, e.g. "tcp port 443" or "udp port 53"')
    parser.add_argument("--count", type=int, default=20, help="Packets to capture (default 20)")
    parser.add_argument("--pcap", help="Analyse a saved .pcap file instead of live capture")
    parser.add_argument("--demo", action="store_true", help="Show sample output, no admin needed")
    args = parser.parse_args()

    if args.demo:
        run_demo()
        return

    rows = []

    def handle(packet):
        row = describe(packet)
        if row:
            rows.append(row)
            print_row(row)

    try:
        if args.pcap:
            print(f"Reading {args.pcap} ...\n")
            for packet in rdpcap(args.pcap):
                handle(packet)
        else:
            print("Capturing... press Ctrl+C to stop early.\n")
            sniff(iface=args.iface, filter=args.filter or None,
                  count=args.count, prn=handle, store=False)
    except PermissionError:
        sys.exit("Permission denied. Live capture needs admin rights:\n"
                 "  Linux/macOS: sudo python3 network_sniffer.py\n"
                 "  Windows    : run Command Prompt as Administrator\n"
                 "Or try:  python3 network_sniffer.py --demo")
    except KeyboardInterrupt:
        print("\nStopped by user.")

    print_summary(rows)


if __name__ == "__main__":
    main()
