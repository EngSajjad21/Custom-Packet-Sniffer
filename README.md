# Custom Packet Sniffer

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![Scapy](https://img.shields.io/badge/built%20with-Scapy-orange.svg)](https://scapy.net/)

An authorized Python packet-analysis tool for cleartext HTTP, FTP, and DNS traffic. It detects likely credential patterns while redacting captured values in terminal and log output.

## Features

- HTTP, FTP, and DNS packet inspection.
- Heuristic detection of usernames, passwords, and tokens.
- Optional BPF filters and interface selection.
- Optional tee logging with `--log`.
- Redaction of detected sensitive values in output.

This tool does not decrypt HTTPS traffic and must only be used on networks you own or are explicitly authorized to monitor.

## Installation

```bash
sudo apt-get install libpcap-dev
# Windows: install Npcap with WinPcap API-compatible mode
python -m pip install -r requirements.txt
```

## Usage

```bash
sudo python3 sniffer.py
sudo python3 sniffer.py -i eth0
sudo python3 sniffer.py -f "tcp port 80 or tcp port 21"
sudo python3 sniffer.py --log capture.log
```

The log file contains the same redacted output shown in the terminal. Raw credentials are never intentionally written by the application.

## Testing

```bash
python -m pytest -q
```

## License

Distributed under the GNU General Public License v3.0. See [LICENSE](LICENSE).
