import io
from contextlib import redirect_stdout

from scapy.all import DNS, DNSQR, Ether, IP, Raw, TCP, UDP
from scapy.layers.http import HTTPRequest

from sniffer import detect_credentials, packet_callback


def capture(packet):
    output = io.StringIO()
    with redirect_stdout(output):
        packet_callback(packet)
    return output.getvalue()


def test_http_request_with_creds():
    packet = (
        Ether()
        / IP(src="192.168.1.10", dst="192.168.1.20")
        / TCP(dport=80)
        / HTTPRequest(Method="POST", Host="example.com", Path="/login")
        / Raw(load="username=admin&password=secretpassword123")
    )
    output = capture(packet)
    assert "HTTP (Request)" in output
    assert "Possible cleartext credentials" in output
    assert "secretpassword123" not in output


def test_dns_query():
    packet = (
        Ether()
        / IP(src="192.168.1.10", dst="8.8.8.8")
        / UDP(sport=12345, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="www.google.com"))
    )
    assert "www.google.com" in capture(packet)


def test_ftp_credentials():
    packet = (
        Ether()
        / IP(src="192.168.1.10", dst="192.168.1.50")
        / TCP(dport=21)
        / Raw(load="PASS hunter2\r\n")
    )
    output = capture(packet)
    assert "FTP" in output
    assert "Possible cleartext credentials" in output
    assert "hunter2" not in output


def test_generic_sensitive_data():
    packet = (
        Ether()
        / IP(src="10.0.0.1", dst="10.0.0.2")
        / TCP(dport=8080)
        / Raw(load="auth_token=super-secret-token-value")
    )
    output = capture(packet)
    assert "Possible cleartext credentials" in output
    assert "super-secret-token-value" not in output


def test_credential_detector():
    assert detect_credentials("username=admin&password=secret")
