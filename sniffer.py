#!/usr/bin/env python3
"""Capture and analyze authorized cleartext HTTP, FTP, and DNS traffic."""

import argparse
import re
import sys

from colorama import Fore, Style, init
from scapy.all import Raw, sniff
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.http import HTTPRequest, HTTPResponse
from scapy.layers.inet import IP, TCP, UDP

init(autoreset=True)

CREDENTIAL_PATTERNS = [
    re.compile(r"(?:user|username|login|email|account)\s*[:=]\s*([^\s&;]+)", re.I),
    re.compile(r"(?:pass|password|pwd|secret|auth)\s*[:=]\s*([^\s&;]+)", re.I),
    re.compile(r"auth(?:entication)?[_\s-]*token\s*[:=]\s*([^\s&;]+)", re.I),
    re.compile(r"bearer\s+([a-zA-Z0-9\-._~+/]+)", re.I),
]


def get_args():
    parser = argparse.ArgumentParser(description="Authorized packet analysis tool")
    parser.add_argument("-i", "--interface", help="Network interface to sniff on")
    parser.add_argument("-f", "--filter", help="Custom BPF filter")
    parser.add_argument("-l", "--log", help="Also write terminal output to this file")
    return parser.parse_args()


def process_payload(payload):
    if not payload:
        return ""
    if isinstance(payload, str):
        return payload.strip()
    return payload.decode("utf-8", errors="replace").strip()


def detect_credentials(data):
    detected = []
    for pattern in CREDENTIAL_PATTERNS:
        detected.extend(pattern.findall(data))
    return list(set(detected))


def redact_sensitive(data):
    redacted = data
    for pattern in CREDENTIAL_PATTERNS:
        redacted = pattern.sub(
            lambda match: f"{match.group(0).split(match.group(1))[0]}********",
            redacted,
        )
    redacted = re.sub(r"\b(PASS)\s+[^\r\n]+", r"\1 ********", redacted, flags=re.I)
    redacted = re.sub(r"\b(USER)\s+[^\r\n]+", r"\1 ********", redacted, flags=re.I)
    return redacted


def log_alert(message):
    print(f"\n{Fore.RED}{Style.BRIGHT}[ALERT] {message}{Style.RESET_ALL}")


def packet_callback(packet):
    if not packet.haslayer(IP):
        return

    src_ip, dst_ip = packet[IP].src, packet[IP].dst
    protocol = "UNKNOWN"
    extracted_data = ""
    is_sensitive = False

    if packet.haslayer(DNS) and packet.haslayer(DNSQR):
        protocol = "DNS"
        extracted_data = f"DNS Query: {process_payload(packet[DNSQR].qname)}"
    elif packet.haslayer(HTTPRequest):
        protocol = "HTTP (Request)"
        method = process_payload(packet[HTTPRequest].Method)
        host = process_payload(packet[HTTPRequest].Host)
        path = process_payload(packet[HTTPRequest].Path)
        extracted_data = f"{method} {host}{path}"
        if packet.haslayer(Raw):
            load = process_payload(packet[Raw].load)
            extracted_data += f" | Payload: {redact_sensitive(load)}"
            is_sensitive = bool(detect_credentials(load))
    elif packet.haslayer(HTTPResponse):
        protocol = "HTTP (Response)"
        extracted_data = "HTTP Response detected"
    elif packet.haslayer(TCP) and (
        packet[TCP].dport == 21 or packet[TCP].sport == 21
    ):
        protocol = "FTP"
        if packet.haslayer(Raw):
            ftp_cmd = process_payload(packet[Raw].load)
            extracted_data = f"FTP Data: {redact_sensitive(ftp_cmd)}"
            is_sensitive = bool(re.search(r"\b(USER|PASS)\b", ftp_cmd, re.I))
    elif packet.haslayer(Raw):
        load = process_payload(packet[Raw].load)
        if detect_credentials(load):
            port = packet[TCP].dport if packet.haslayer(TCP) else packet[UDP].dport
            protocol = f"TCP/UDP (Port {port})"
            extracted_data = f"Detected in Raw: {redact_sensitive(load)}"
            is_sensitive = True

    if extracted_data:
        print("-" * 60)
        color = Fore.CYAN if protocol != "UNKNOWN" else Fore.WHITE
        print(f"{Fore.GREEN}Source: {src_ip} -> {Fore.GREEN}Destination: {dst_ip}")
        print(f"{color}Protocol: {protocol}")
        print(f"Extracted: {extracted_data}")
        if is_sensitive:
            log_alert("Possible cleartext credentials or sensitive data detected!")
            print(f"{Fore.YELLOW}Sensitive Buffer: {extracted_data}")


class Tee:
    def __init__(self, *streams):
        self.streams = streams

    def write(self, data):
        for stream in self.streams:
            stream.write(data)
            stream.flush()

    def flush(self):
        for stream in self.streams:
            stream.flush()


def main():
    args = get_args()
    log_file = None
    original_stdout = sys.stdout
    try:
        if args.log:
            log_file = open(args.log, "a", encoding="utf-8")
            sys.stdout = Tee(original_stdout, log_file)

        print(f"{Fore.BLUE}{Style.BRIGHT}[*] Starting Custom Packet Sniffer...")
        print(f"{Fore.BLUE}[*] Monitoring interface: {args.interface or 'default'}")
        bpf_filter = args.filter or "tcp port 80 or tcp port 21 or udp port 53"
        print(f"{Fore.BLUE}[*] Applied BPF Filter: {bpf_filter}")
        print(f"{Fore.YELLOW}[!] Press Ctrl+C to stop.\n")
        sniff(iface=args.interface, filter=bpf_filter, prn=packet_callback, store=0)
    except KeyboardInterrupt:
        print(f"\n{Fore.BLUE}[*] Stopping sniffer...")
    except PermissionError:
        print(f"\n{Fore.RED}[!] Permission denied. Run as root/administrator.")
        return 1
    except Exception as exc:
        print(f"\n{Fore.RED}[!] An error occurred: {exc}")
        return 1
    finally:
        sys.stdout = original_stdout
        if log_file:
            log_file.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
