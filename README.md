# CodeAlpha Cyber Security — Task 1: Basic Network Sniffer

**Author:** Muhammad Abbubakar · Rustam, Mardan, Pakistan
**Internship:** CodeAlpha Cyber Security (1 month)

A small, readable Python packet sniffer built with **Scapy**. It captures
network packets and shows, in plain language, who is talking to whom:
source IP, destination IP, protocol (TCP / UDP / ICMP), ports, packet size
and a short payload preview. At the end it prints a summary — protocol
counts and the busiest talkers on the network.

## Why I built it this way

Most beginner sniffers dump raw bytes that nobody can read. I wanted output
a student can actually learn from, so every line answers four questions:
*When? Who → whom? Which protocol and port? How big, and what does the
payload look like?* The demo mode means anyone can see it work in five
seconds, even without admin rights.

## Safety first

- Run it **only on your own computer / home network** or a lab you own.
- Capturing other people's traffic without permission can be illegal.
- The tool only *reads* packets. It never modifies or injects traffic,
  and it does not save payloads to disk.

## Install

```bash
pip install -r requirements.txt
```

Windows users also need [Npcap](https://npcap.com) for live capture.

## Run

```bash
# 1) Demo — sample packets, no admin needed (start here)
python3 network_sniffer.py --demo

# 2) Live capture — 20 packets (admin / sudo required)
sudo python3 network_sniffer.py --count 20

# 3) Only HTTPS traffic on a specific interface
sudo python3 network_sniffer.py --iface wlan0 --filter "tcp port 443" --count 50

# 4) Analyse a saved capture file
python3 network_sniffer.py --pcap capture.pcap
```

## Sample output

See [`sample_output.txt`](sample_output.txt). The interesting part:

| Traffic | What the sniffer sees | Lesson |
|---|---|---|
| TCP 443 (HTTPS) | IPs and ports only, payload encrypted | Encryption works |
| UDP 53 (DNS) | The domain being looked up | Plain DNS leaks browsing |
| TCP 80 (HTTP) | Full readable request line | Never send secrets over HTTP |
| ICMP | Ping traffic | Useful for diagnostics |

## What I learned

- A packet is layered: Ethernet → IP → TCP/UDP → payload. Scapy makes
  each layer easy to inspect.
- Metadata (IPs, ports, timing, size) is visible even when content is
  encrypted — privacy is more than just hiding the message.
- BPF filters (`tcp port 443`) keep captures small and focused.
- Live capture needs elevated privileges because raw sockets are powerful;
  that permission gate is itself a security control.

## Files

- `network_sniffer.py` — the sniffer (commented, beginner-friendly)
- `requirements.txt` — dependencies (Scapy)
- `sample_output.txt` — demo output with explanation
