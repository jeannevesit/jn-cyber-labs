"""Packet parsing primitives for JN Shark.

Lesson 01 will extend this module step-by-step to decode TCP/UDP ports,
DNS queries, ARP traffic, and detect plaintext HTTP credentials/requests.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from scapy.all import ARP, IP, TCP, UDP, rdpcap  # type: ignore[attr-defined]


@dataclass(slots=True)
class PacketSummary:
    """Minimal structured representation of a captured network packet."""

    index: int
    source: str
    destination: str
    protocol: str
    length: int
    status: str = "Normal"


def summarize_packet(index: int, packet) -> PacketSummary:
    """Extract a basic Layer-2/Layer-3/Layer-4 summary from a Scapy packet."""
    source = "N/A"
    destination = "N/A"
    protocol = "OTHER"
    status = "Normal"

    if packet.haslayer(ARP):
        source = packet[ARP].psrc
        destination = packet[ARP].pdst
        protocol = "ARP"
    elif packet.haslayer(IP):
        source = packet[IP].src
        destination = packet[IP].dst
        if packet.haslayer(TCP):
            protocol = "TCP"
            # Lesson 01 TODO: Inspect dport/sport & payload to flag plaintext HTTP (port 80)
        elif packet.haslayer(UDP):
            protocol = "UDP"
            # Lesson 01 TODO: Identify DNS traffic (port 53) and extract queried domains
        else:
            protocol = f"IP/{packet[IP].proto}"

    return PacketSummary(
        index=index,
        source=source,
        destination=destination,
        protocol=protocol,
        length=len(packet),
        status=status,
    )


def inspect_pcap(pcap_path: Path, limit: int = 20) -> list[PacketSummary]:
    """Read packets from a PCAP file and return structured summaries."""
    packets = rdpcap(str(pcap_path), count=limit)
    return [summarize_packet(idx, pkt) for idx, pkt in enumerate(packets, start=1)]
