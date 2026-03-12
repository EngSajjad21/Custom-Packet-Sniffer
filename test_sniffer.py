from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, Raw
from scapy.layers.http import HTTPRequest, HTTPResponse
from sniffer import packet_callback
import io
import sys

def test_http_request_with_creds():
    print("\n[TEST] HTTP Request with Credentials")
    # Build a mock HTTP packet with credentials in the Raw payload
    pkt = (Ether() / IP(src="192.168.1.10", dst="192.168.1.20") / 
           TCP(dport=80) / 
           HTTPRequest(Method="POST", Host="example.com", Path="/login") / 
           Raw(load="username=admin&password=secretpassword123"))
    packet_callback(pkt)

def test_dns_query():
    print("\n[TEST] DNS Query")
    pkt = (Ether() / IP(src="192.168.1.10", dst="8.8.8.8") / 
           UDP(sport=12345, dport=53) / 
           DNS(rd=1, qd=DNSQR(qname="www.google.com")))
    packet_callback(pkt)

def test_ftp_credentials():
    print("\n[TEST] FTP Credentials")
    # FTP USER command
    pkt_user = (Ether() / IP(src="192.168.1.10", dst="192.168.1.50") / 
                TCP(dport=21) / 
                Raw(load="USER anonymous\r\n"))
    packet_callback(pkt_user)
    
    # FTP PASS command
    pkt_pass = (Ether() / IP(src="192.168.1.10", dst="192.168.1.50") / 
                TCP(dport=21) / 
                Raw(load="PASS hunter2\r\n"))
    packet_callback(pkt_pass)

def test_generic_sensitive_data():
    print("\n[TEST] Generic Sensitive Data in TCP")
    pkt = (Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / 
           TCP(dport=8080) / 
           Raw(load="auth_token=super-secret-token-value"))
    packet_callback(pkt)

if __name__ == "__main__":
    print("Starting Sniffer Logic Verification...")
    test_http_request_with_creds()
    test_dns_query()
    test_ftp_credentials()
    test_generic_sensitive_data()
    print("\nVerification Complete.")
