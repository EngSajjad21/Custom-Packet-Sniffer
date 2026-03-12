# 🛡️ Custom Packet Sniffer

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![Scapy](https://img.shields.io/badge/built%20with-Scapy-orange.svg)](https://scapy.net/)
[![Security Research](https://img.shields.io/badge/focus-Cybersecurity-red.svg)](#)

A professional-grade Network Analysis and Packet Sniffing tool developed in Python. Designed for security engineers and educators to monitor, filter, and analyze unencrypted network traffic with a specialized focus on identifying cleartext credentials.

---

## 🚀 Key Features

- **🎯 Targeted Protocol Filtering**: Deep inspection of **HTTP** (port 80), **FTP** (port 21), and **DNS** (port 53).
- **📝 Application Layer Extraction**: Automatically decodes and displays payloads from web requests, file transfers, and domain queries.
- **🚨 Advanced Credential Detection**: Real-time heuristic analysis using regex patterns to flag usernames, passwords, and auth tokens.
- **🌈 Clean Visuals**: Structured, color-coded terminal output using `colorama` for maximum readability.
- **⚙️ Modular Architecture**: Highly maintainable code structure allowing for easy protocol expansion.

---

## 🛠️ Technology Stack

- **Language**: Python 3.x
- **Core Library**: [Scapy](https://scapy.net/) (Network Packet Manipulation)
- **Styling**: [Colorama](https://pypi.org/project/colorama/) (Terminal coloring)
- **OS Support**: Designed for Linux (primary) and Windows (requires Npcap).

---

## 📥 Installation

### 1. Prerequisites
Ensure you have the necessary system libraries for packet capture:
- **Linux**: `sudo apt-get install libpcap-dev`
- **Windows**: Install [Npcap](https://nmap.org/npcap/) (Enable 'WinPcap API-compatible mode').

### 2. Clone & Setup
```bash
# Clone the repository
git clone https://github.com/EngSajjad21/Custom-Packet-Sniffer.git
cd Custom-Packet-Sniffer

# Install dependencies
pip install -r requirements.txt
```

---

## 📖 Usage Guide

> [!IMPORTANT]
> This tool requires **Administrator/Root** privileges to access raw network sockets.

### Run with default settings (HTTP, FTP, DNS):
```bash
sudo python3 sniffer.py
```

### Specify a network interface:
```bash
sudo python3 sniffer.py -i eth0
```

### Apply a custom BPF filter:
```bash
sudo python3 sniffer.py -f "tcp port 80 or tcp port 21"
```

---

## 📊 Example Visualization

```text
------------------------------------------------------------
Source: 192.168.1.15 -> Destination: 104.26.10.233
Protocol: HTTP (Request)
Extracted: POST example.com/auth | Payload: user=admin&pass=12345678

[ALERT] Possible cleartext credentials or sensitive data detected!
Sensitive Buffer: user=admin&pass=12345678
------------------------------------------------------------
```

---

## 📜 License

Distributed under the **GNU General Public License v3.0**. See `LICENSE` for more information.

---

## ⚠️ Ethical Disclaimer

This tool is intended for **authorized security testing and educational purposes only**. Using this tool to capture data on networks you do not own or have explicit permission to monitor is illegal and unethical. The developer assumes no liability for misuse.

---

<p align="center">
  Developed with ❤️ by <a href="https://github.com/EngSajjad21">Eng. Sajjad</a>
</p>
