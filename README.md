# CodeAlpha Cyber Security — Task 1: Basic Network Sniffer

**Author:** Muhammad Abbubakar · Rustam, Mardan, Pakistan
**Internship:** CodeAlpha Cyber Security (1 month)

This is a small packet sniffer I wrote in Python with **Scapy**. When it
runs, each packet becomes one readable line: the time, source IP,
destination IP, protocol (TCP, UDP or ICMP), the ports, the size, and a
short preview of the payload. When capture stops, it prints a summary —
how many packets of each protocol, and which addresses talked the most.

## Why I built it like this

The first sniffers I tried as a beginner printed raw bytes. Honestly, I
learned nothing from them. So my goal here was different: every line
should answer simple questions. Who sent this? To whom? On which port?
And can I actually read what is inside, or is it encrypted?

Live capture needs admin rights, which stops many students before they
even start. That is why I added `--demo` mode with sample packets — you
can see exactly what the output looks like in a few seconds, no admin
needed. I tested that mode myself before submitting.

## Safety first, please

- Only run this on your own computer or your home network.
- Capturing other people's traffic without permission can be illegal.
- The tool only reads packets. It does not change, inject or forward
  anything, and it does not save payloads to disk.

## Install

```bash
pip install -r requirements.txt
```

On Windows you will also need [Npcap](https://npcap.com) for live capture.

## How to run

```bash
# Start here — sample packets, no admin needed
python3 network_sniffer.py --demo

# Live capture, 20 packets (admin / sudo required)
sudo python3 network_sniffer.py --count 20

# Only HTTPS traffic on one interface
sudo python3 network_sniffer.py --iface wlan0 --filter "tcp port 443" --count 50

# Read a saved capture file instead
python3 network_sniffer.py --pcap capture.pcap
```

## Reading the sample output

`sample_output.txt` shows the demo run with my notes. The part that
surprised me most: with HTTPS (port 443) you can see the addresses but
not the message, while plain HTTP (port 80) shows the request in clear
text. DNS lookups on port 53 are also visible, which is why
DNS-over-HTTPS exists. Small tool, big lesson.

## What this task taught me

- A packet has layers — Ethernet, then IP, then TCP/UDP, then the actual
  data. Scapy lets you peel those layers one by one.
- Even when content is encrypted, the metadata is not: IPs, ports,
  timing and size still tell a story.
- A BPF filter like `tcp port 443` keeps a capture small and useful.
- Needing sudo for live capture is not a bug. Raw sockets are powerful,
  so the permission check is itself a security control.

## Files in this folder

- `network_sniffer.py` — the sniffer itself, commented so beginners can follow
- `requirements.txt` — just Scapy
- `sample_output.txt` — demo output with my explanation underneath
