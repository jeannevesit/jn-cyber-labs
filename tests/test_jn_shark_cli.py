"""Tests for JN Shark v0.1 CLI and protocol/finding analysis."""

from scapy.all import ARP, DNS, DNSQR, IP, TCP, UDP, IPv6, Raw  # type: ignore[attr-defined]
from typer.testing import CliRunner

from jn_core.models import Severity
from jn_shark.cli import app
from jn_shark.parser import summarize_packet

runner = CliRunner()


def test_jn_shark_info_command() -> None:
    result = runner.invoke(app, ["info"])
    assert result.exit_code == 0
    assert "JN SHARK" in result.stdout


def test_summarize_decodes_http_dns_tls_and_arp() -> None:
    http_pkt = (
        IP(src="10.0.0.8", dst="10.0.0.2")
        / TCP(sport=51512, dport=80, flags="PA")
        / Raw(load=b"GET /login HTTP/1.1\r\nHost: lab.local\r\n\r\n")
    )
    dns_pkt = (
        IP(src="10.0.0.5", dst="10.0.0.1")
        / UDP(sport=53000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="web-target.lab"))
    )
    tls_pkt = IP(src="10.0.0.4", dst="10.0.0.3") / TCP(sport=55000, dport=443, flags="S")
    arp_pkt = ARP(psrc="10.0.0.9", pdst="10.0.0.1")

    http_summary, http_finding = summarize_packet(1, http_pkt)
    dns_summary, dns_finding = summarize_packet(2, dns_pkt)
    tls_summary, tls_finding = summarize_packet(3, tls_pkt)
    arp_summary, arp_finding = summarize_packet(4, arp_pkt)

    assert http_summary.protocol == "HTTP"
    assert http_summary.status == "Review"
    assert "GET /login HTTP/1.1" in http_summary.info
    assert http_finding is not None
    assert http_finding.severity == Severity.MEDIUM

    assert dns_summary.protocol == "DNS"
    assert "web-target.lab" in dns_summary.info
    assert dns_finding is None

    assert tls_summary.protocol == "TLS"
    assert tls_summary.status == "Normal"
    assert tls_finding is None

    assert arp_summary.protocol == "ARP"
    assert arp_summary.status == "Review"
    assert arp_finding is None


def test_summarize_preserves_ipv6_endpoints() -> None:
    packet = IPv6(src="2001:db8::1", dst="2001:db8::2") / UDP(sport=12345, dport=12346)
    summary, finding = summarize_packet(1, packet)

    assert summary.source == "2001:db8::1"
    assert summary.destination == "2001:db8::2"
    assert summary.protocol == "UDP"
    assert finding is None
