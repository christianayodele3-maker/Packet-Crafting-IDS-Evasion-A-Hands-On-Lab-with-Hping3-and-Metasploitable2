# Packet Crafting & IDS Evasion: A Hands-On Lab with Hping3 and Metasploitable2

**Author:** Samuel Ayodele Christian ([@Haywhy0x](https://github.com/Haywhy0x))

A practical, hands-on exploration of how trust-based network defenses can be bypassed using packet crafting — covering IP spoofing, port scanning, SYN flooding, and DNS tunneling — along with detection and mitigation techniques for each.

---

## Table of Contents

- [Overview](#overview)
- [Lab Environment](#lab-environment)
- [1. IP Spoofing](#1-ip-spoofing)
- [2. Port Scanning](#2-port-scanning)
- [3. Flooding (Denial of Service)](#3-flooding-denial-of-service)
- [4. DNS Tunneling](#4-dns-tunneling)
- [Key Takeaways](#key-takeaways)
- [Disclaimer](#disclaimer)

---

## Overview

Most network security controls — firewalls, intrusion detection systems (IDS), and even basic logging — rely on **trusting surface-level signals**: a source IP address, a protocol number, a port, or a packet count. This project demonstrates, step by step, how each of those trust assumptions can be exploited using **Hping3**, a command-line packet crafting tool, against a deliberately vulnerable target (**Metasploitable2**).

Every attack technique here is paired with a corresponding **detection or mitigation method**, so this lab covers both the offensive and defensive sides of each concept.

---

## Lab Environment

| Component | Role | IP Address |
|---|---|---|
| Kali Linux | Attacker machine | `192.168.56.102` |
| Metasploitable2 | Vulnerable target | `192.168.56.101` |

- **Network mode:** VirtualBox Host-Only Adapter (fully isolated from the internet and host LAN)
- **Tools used:** Hping3, Nmap, Wireshark, tcpdump
- **Target OS:** Metasploitable2 (Ubuntu-based, intentionally vulnerable)

**Figure 1: Lab topology confirmed**
![Figure 1](figure1-topology.jpeg)
*Ping test confirming 0% packet loss between Kali (192.168.56.102) and Metasploitable2 (192.168.56.101) on an isolated Host-Only network.*

> ⚠️ **Safety note:** This entire lab was conducted inside an isolated virtual network. No real/public network, IP address, or system outside this controlled environment was targeted at any point.

---

## 1. IP Spoofing

### What it is
IP spoofing means forging the **source address** field in a packet's header — making a receiving machine believe the traffic came from somewhere other than its true origin. Basic IP does not authenticate source addresses, so the receiver has no built-in way to verify the claim.

### Command
```bash
sudo hping3 192.168.56.101 --udp --spoof 192.168.56.200
```

**Figure 2: Baseline ICMP packet (before spoofing)**
![Figure 2](figure2-baseline-icmp.jpeg)
*Normal, honest ICMP exchange — Source: 192.168.56.102, Destination: 192.168.56.101 — captured in Wireshark as a reference point.*

**Figure 3: Spoofed UDP packet accepted by target**
![Figure 3](figure3-spoofed-udp.jpeg)
*Wireshark confirms Source Address: 192.168.56.200 (fabricated) — a machine that does not exist on the network — yet the packet was built and sent successfully.*

**Figure 4: Victim-side view (tcpdump)**
![Figure 4](figure4-victim-tcpdump.jpeg)
*Metasploitable's own tcpdump capture shows it received and logged traffic as genuinely originating from 192.168.56.200, with no way to distinguish it from a real sender.*

### Detection: ARP-table correlation
On a local network, a device cannot communicate without first being resolvable via ARP. If a source IP in captured traffic has no corresponding ARP entry, that is a strong indicator of spoofing.

```bash
arp -n
```

**Figure 5: Detection proof**
![Figure 5](figure5-arp-detection.jpeg)
*The spoofed address (192.168.56.200) is completely absent from the ARP table, despite packets claiming to originate from it — proving the address does not exist on the segment.*

### Detection: MAC-level correlation
```bash
sudo tcpdump -i eth0 src 192.168.56.200 -e
```

**Figure 6: MAC-level correlation**
![Figure 6](figure6-mac-correlation.jpeg)
*The Ethernet (Layer 2) source MAC address matches Kali's real network interface (08:00:27:c3:fb:76), exposing the true sender despite the forged IP (Layer 3) claim.*

**Conclusion:** IP-based logging/blocking alone is insufficient. Layer 2 (MAC) correlation defeats Layer 3 (IP) spoofing on a local network.

---

## 2. Port Scanning

### What it is
Port scanning identifies which services are listening on a target by sending probe packets and observing the response:
- **SYN-ACK** reply → port is **open**
- **RST-ACK** reply → port is **closed**
- **No reply** → port is likely **filtered** by a firewall

### Full scan with Nmap
```bash
nmap 192.168.56.101
```

**Figure 7: Nmap scan revealing 23 open ports/services on Metasploitable2**
![Figure 7](figure7-nmap-scan.jpeg)
*Nmap enumerated 23 open ports in under 2 seconds, including high-risk services such as FTP (21), Telnet (23), and several intentionally backdoored services unique to Metasploitable2.*

### Manual verification with Hping3 (SYN scan)
```bash
# Open port
sudo hping3 -S 192.168.56.101 -p 80 -c 2

# Closed port
sudo hping3 -S 192.168.56.101 -p 8080 -c 2
```

**Figure 8: Manual SYN-scan verification**
![Figure 8](figure8-syn-verification.jpeg)
*Port 80 replies with `flags=SA` (SYN-ACK), confirming the HTTP service is open — manually verifying Nmap's automated result at the raw packet level.*

**Figure 9: Open vs Closed port comparison**
![Figure 9](figure9-open-vs-closed.jpeg)
*Side-by-side comparison: port 80 (open) replies `SA` with window size 5840; port 8080 (closed) replies `RA` (RST-ACK) with window size 0.*

### Defenses against Port Scanning
- **Default-deny firewall rules** — only expose ports that are strictly necessary; use `DROP` instead of `REJECT` to deny scanners useful information.
- **Rate limiting** (e.g., `fail2ban`) — detect and block IPs making abnormally rapid connection attempts across multiple ports.
- **IDS/IPS signature detection** — tools like Snort can flag scan *patterns* (e.g., many SYNs to different ports from one source in a short window).
- **Port knocking** — keep sensitive services invisible until a secret connection sequence is received.

---

## 3. Flooding (Denial of Service)

### What it is
Instead of a handful of controlled packets, a flood sends packets at maximum speed and volume — overwhelming a target's ability to process traffic, regardless of whether any real vulnerability exists.

### Command
```bash
sudo hping3 192.168.56.101 -S -p 22 --rand-source --flood
```
- `--rand-source` assigns a new randomized fake source IP to every packet, defeating simple IP-based blocking.
- `--flood` sends packets as fast as possible without waiting for replies.

**Figure 10: Flood statistics**
![Figure 10](figure10-flood-stats.jpeg)
*169,431 packets transmitted in approximately 10 seconds (~16,000+ packets/sec) from a single attacking machine. 0 packets received — expected, since replies were sent to randomized, non-existent source addresses.*

**Observed impact:** During the flood, the target's own packet capture tool (tcpdump) scrolled faster than it could be read in real time — demonstrating that even defensive monitoring tools can be overwhelmed during a high-volume flood. The target returned to normal responsiveness immediately once the flood was stopped, confirming temporary resource exhaustion rather than permanent failure.

### Defenses against Flooding
- **SYN cookies** — prevents resource allocation until a handshake is verified:
  ```bash
  sudo sysctl -w net.ipv4.tcp_syncookies=1
  ```
- **Ingress/Egress filtering (BCP38)** — block packets with spoofed source IPs at the network edge, before they can be sent at all.
- **Connection-rate thresholds** — flag/limit any single source exceeding a defined packet rate (less effective against `--rand-source`, but still a layer of defense).
- **DDoS mitigation services** (e.g., Cloudflare, AWS Shield) — absorb large-scale floods upstream of the actual server.
- **Load balancing and redundancy** — distribute traffic so no single point of failure exists.

---

## 4. DNS Tunneling

### What it is
DNS tunneling encodes arbitrary data inside DNS-formatted packets (port 53), exploiting the fact that firewalls almost universally permit DNS traffic through — since blocking it would break basic internet functionality. The same mechanism is also used legitimately to bypass restrictive networks (e.g., paid public Wi-Fi), and maliciously for data exfiltration or command-and-control communication past a firewall.

### Command
```bash
echo "This is secret test data" > data.txt
sudo hping3 -2 -p 53 -E data.txt -d 26 -c 3 192.168.56.101
```
- `-2` → UDP mode (DNS's standard transport)
- `-p 53` → DNS's standard port, chosen to blend in with routine traffic
- `-E data.txt` → attaches the file's content as the packet payload
- `-d 26` → sets the payload size in bytes

### Verification
```bash
sudo tcpdump -i eth0 -A port 53
```

**Figure 11: DNS tunneling proof**
![Figure 11](figure11-dns-tunneling.jpeg)
*Raw ASCII capture shows the smuggled text ("This is secret test data") riding inside a packet on port 53. Notably, tcpdump itself attempted to parse the payload as a legitimate DNS query — demonstrating that protocol-based trust can deceive packet-inspection tools, not just firewalls.*

### Defenses against DNS Tunneling
- **Query length/frequency monitoring** — flag abnormally long or frequent DNS queries to a single domain.
- **Deep Packet Inspection (DPI)** — verify that traffic on port 53 is actually well-formed DNS, rather than trusting the port number alone.
- **DNS response validation** — reject malformed responses or unusual record types often abused for larger data payloads (e.g., TXT records).
- **Restrict recursive resolution** — limit internal hosts to querying only trusted internal DNS servers.
- **Threshold-based anomaly alerting** — flag hosts generating DNS traffic volume well above their normal baseline.

---

## Key Takeaways

| Technique | Exploits | Primary Defense |
|---|---|---|
| IP Spoofing | Source IP is unauthenticated | MAC-level correlation / ARP inspection |
| Port Scanning | TCP handshake reveals service state | Firewall rules + rate limiting + IDS signatures |
| Flooding (DoS) | Volume alone evades signature-based detection | SYN cookies + ingress filtering + rate limiting |
| DNS Tunneling | Firewalls universally trust DNS/ICMP | Deep packet inspection + anomaly monitoring |

**The unifying lesson:** every technique in this lab succeeds because a defense trusted a surface-level signal — an IP address, a protocol number, or a raw packet count — instead of verifying actual intent or legitimacy. Signature- and trust-based security controls must be paired with behavior- and anomaly-based detection to close these gaps.

---

## Disclaimer

All testing in this repository was performed exclusively within an isolated VirtualBox Host-Only network, against **Metasploitable2** — a virtual machine intentionally designed and distributed for security training and research. No real, external, or production system was accessed, scanned, or targeted at any point. This project is for educational purposes only.

---


