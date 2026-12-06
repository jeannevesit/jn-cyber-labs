"""Smoke tests for JN Shark CLI and packet summary logic."""

from scapy.all import ARP, IP, TCP, UDP  # type: ignore[attr-defined]
from typer.testing import CliRunner

from jn_shark.cli import app
from jn_shark.parser import summarize_packet

runner = CliRunner()


def test_jn_shark_info_command() -> None:
    result = runner.invoke(app, ["info"])
    assert result.exit_code == 0
    assert "JN SHARK" in result.stdout


def test_summarize_basic_packets() -> None:
    tcp_pkt = IP(src="10.0.0.8", dst="10.0.0.2") / TCP(sport=51512, dport=80)
    udp_pkt = IP(src="10.0.0.5", dst="10.0.0.1") / UDP(sport=53000, dport=53)
    arp_pkt = ARP(psrc="10.0.0.9", pdst="10.0.0.1")

    tcp_summary = summarize_packet(1, tcp_pkt)
    udp_summary = summarize_packet(2, udp_pkt)
    arp_summary = summarize_packet(3, arp_pkt)

    assert tcp_summary.protocol == "TCP"
    assert tcp_summary.source == "10.0.0.8"
    assert udp_summary.protocol == "UDP"
    assert arp_summary.protocol == "ARP"
    assert arp_summary.source == "10.0.0.9"
