#!/usr/bin/env python3
"""
Custom Packet Sniffer
A security tool to capture and analyze HTTP, FTP, and DNS traffic for sensitive data.
"""

import argparse
import re
import sys
from scapy.all import sniff, conf, Raw
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.http import HTTPRequest, HTTPResponse
from colorama import init, Fore, Style

# Initialize colorama for cross-platform colored output
init(autoreset=True)

# Regex patterns for sensitive data detection
CREDENTIAL_PATTERNS = [
    re.compile(r'(?:user|username|login|email|account)\s*[:=]\s*([^\s&;]+)', re.IGNORECASE),
    re.compile(r'(?:pass|password|pwd|secret|auth)\s*[:=]\s*([^\s&;]+)', re.IGNORECASE),
    re.compile(r'auth(?:entication)?\s*token\s*[:=]\s*([^\s&;]+)', re.IGNORECASE),
    re.compile(r'bearer\s+([a-zA-Z0-9\-\._~\+\/]+)', re.IGNORECASE)
]

def get_args():
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(description="Custom Packet Sniffer for Security Analysis")
    parser.add_argument("-i", "--interface", help="Network interface to sniff on (e.g., eth0, wlan0, lo)")
    parser.add_argument("-f", "--filter", help="Custom BPF filter (e.g., 'tcp port 80')")
    parser.add_argument("-l", "--log", help="Log captured data to a file")
    return parser.parse_args()

def process_payload(payload):
    """Clean and decode payload if possible."""
    if not payload:
        return ""
    try:
        # Attempt to decode as UTF-8, replacing errors
        return payload.decode('utf-8', errors='replace').strip()
    except Exception:
        return str(payload)

def detect_credentials(data):
    """Search for sensitive patterns in the data string."""
    detected = []
    for pattern in CREDENTIAL_PATTERNS:
        matches = pattern.findall(data)
        if matches:
            detected.extend(matches)
    return list(set(detected))

def log_alert(message):
    """Print a security alert in red."""
    print(f"\n{Fore.RED}{Style.BRIGHT}[ALERT] {message}{Style.RESET_ALL}")

def packet_callback(packet):
    """Callback function for each captured packet."""
    if not packet.haslayer(IP):
        return

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst
    protocol = "UNKNOWN"
    extracted_data = ""
    is_sensitive = False

    # 1. DNS Analysis (UDP Port 53)
    if packet.haslayer(DNS) and packet.haslayer(DNSQR):
        protocol = "DNS"
        query = process_payload(packet[DNSQR].qname)
        extracted_data = f"DNS Query: {query}"

    # 2. HTTP Analysis (TCP Port 80)
    elif packet.haslayer(HTTPRequest):
        protocol = "HTTP (Request)"
        method = process_payload(packet[HTTPRequest].Method)
        host = process_payload(packet[HTTPRequest].Host)
        path = process_payload(packet[HTTPRequest].Path)
        extracted_data = f"{method} {host}{path}"
        
        # Check for Raw payload in HTTP Request (often contains POST data)
        if packet.haslayer(Raw):
            load = process_payload(packet[Raw].load)
            extracted_data += f" | Payload: {load}"
            if detect_credentials(load):
                is_sensitive = True

    elif packet.haslayer(HTTPResponse):
        protocol = "HTTP (Response)"
        extracted_data = "HTTP Response detected"

    # 3. FTP Analysis (TCP Port 21)
    elif packet.haslayer(TCP) and (packet[TCP].dport == 21 or packet[TCP].sport == 21):
        protocol = "FTP"
        if packet.haslayer(Raw):
            ftp_cmd = process_payload(packet[Raw].load)
            extracted_data = f"FTP Data: {ftp_cmd}"
            # FTP uses cleartext commands like USER and PASS
            if "USER" in ftp_cmd or "PASS" in ftp_cmd:
                is_sensitive = True

    # Generic TCP/UDP fallthrough for Raw data extraction if not already handled
    elif packet.haslayer(Raw) and not extracted_data:
        load = process_payload(packet[Raw].load)
        if load:
            # Check if it looks interesting (cleartext credentials)
            creds = detect_credentials(load)
            if creds:
                protocol = f"TCP/UDP (Port {packet[TCP].dport if packet.haslayer(TCP) else packet[UDP].dport})"
                extracted_data = f"Detected in Raw: {load}"
                is_sensitive = True

    # Display results if we have something interesting
    if extracted_data:
        print("-" * 60)
        color = Fore.CYAN if protocol != "UNKNOWN" else Fore.WHITE
        print(f"{Fore.GREEN}Source: {src_ip} -> {Fore.GREEN}Destination: {dst_ip}")
        print(f"{color}Protocol: {protocol}")
        print(f"Extracted: {extracted_data}")
        
        if is_sensitive:
            log_alert("Possible cleartext credentials or sensitive data detected!")
            # Highlight parts of the data if possible, or just repeat the alert
            print(f"{Fore.YELLOW}Sensitive Buffer: {extracted_data}")

def main():
    args = get_args()
    
    interface = args.interface
    print(f"{Fore.BLUE}{Style.BRIGHT}[*] Starting Custom Packet Sniffer...")
    
    if interface:
        print(f"{Fore.BLUE}[*] Monitoring interface: {interface}")
    else:
        print(f"{Fore.BLUE}[*] Monitoring default interface")

    # Define BPF filter
    # Default: HTTP (80), FTP (21), DNS (53)
    bpf_filter = args.filter if args.filter else "tcp port 80 or tcp port 21 or udp port 53"
    print(f"{Fore.BLUE}[*] Applied BPF Filter: {bpf_filter}")
    print(f"{Fore.YELLOW}[!] Press Ctrl+C to stop.\n")

    try:
        # sniff() is the main capture loop
        sniff(iface=interface, filter=bpf_filter, prn=packet_callback, store=0)
    except KeyboardInterrupt:
        print(f"\n{Fore.BLUE}[*] Stopping sniffer...")
        sys.exit(0)
    except PermissionError:
        print(f"\n{Fore.RED}[!] Error: Permission denied. Please run as root/administrator.")
        sys.exit(1)
    except Exception as e:
        print(f"\n{Fore.RED}[!] An error occurred: {e}")
        sys.exit(1)

if __name__ == "__main__":
    # Import HTTP layers explicitly for Scapy 2.4.3+
    try:
        from scapy.layers.http import HTTP
    except ImportError:
        pass
    main()
