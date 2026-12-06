"""Packet parsing and security analysis engine for JN Shark v0.1."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from scapy.all import ARP, DNS, DNSQR, IP, TCP, UDP, IPv6, Raw, rdpcap  # type: ignore[attr-defined]

from jn_core.models import Finding, Severity

HTTP_PREFIXES = (
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"HTTP/",
)


@dataclass(slots=True)
class PacketSummary:
    """Structured summary of a single captured network packet."""

    index: int
    source: str
    destination: str
    protocol: str
    length: int
    status: str = "Normal"
    src_port: int | None = None
    dst_port: int | None = None
    info: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize summary to a JSON-friendly dictionary."""
        return asdict(self)


@dataclass(slots=True)
class CaptureReport:
    """Aggregated packet summaries, observed hosts, and security findings."""

    filename: str
    packets: list[PacketSummary]
    hosts: list[str]
    findings: list[Finding]


def _extract_http_first_line(payload: bytes) -> str | None:
    """Return the first line of an HTTP message if payload looks like plaintext HTTP."""
    if not payload.startswith(HTTP_PREFIXES):
        return None
    first_line = payload.split(b"\r\n", 1)[0].split(b"\n", 1)[0]
    return first_line.decode("utf-8", errors="replace").strip()


def summarize_packet(index: int, packet) -> tuple[PacketSummary, Finding | None]:
    """Decode L2/L3/L4/L7 metadata from a Scapy packet and flag security risks."""
    source = "N/A"
    destination = "N/A"
    protocol = "OTHER"
    status = "Normal"
    src_port: int | None = None
    dst_port: int | None = None
    info = ""
    finding: Finding | None = None

    if packet.haslayer(ARP):
        arp = packet[ARP]
        source = str(arp.psrc)
        destination = str(arp.pdst)
        protocol = "ARP"
        op_label = "Who-has" if arp.op == 1 else "Is-at"
        info = f"{op_label} {destination} (from {source})"
        status = "Review"

    elif IP in packet or IPv6 in packet:
        ip = packet[IP] if IP in packet else packet[IPv6]
        source = str(ip.src)
        destination = str(ip.dst)

        if packet.haslayer(TCP):
            tcp = packet[TCP]
            src_port = int(tcp.sport)
            dst_port = int(tcp.dport)
            protocol = "TCP"
            info = f"{src_port} -> {dst_port} [{tcp.flags}]"

            raw_payload = bytes(packet[Raw].load) if packet.haslayer(Raw) else b""
            http_line = _extract_http_first_line(raw_payload)

            if http_line is not None or 80 in (src_port, dst_port):
                protocol = "HTTP"
                status = "Review"
                if http_line:
                    info = f"{src_port} -> {dst_port} | {http_line}"
                finding = Finding(
                    tool="jn-shark",
                    title="Unencrypted HTTP traffic detected",
                    severity=Severity.MEDIUM,
                    description=(
                        "Plaintext HTTP communication was observed. Credentials, cookies, "
                        "or session tokens transmitted over HTTP can be intercepted on the network."
                    ),
                    source=f"{source}:{src_port}",
                    destination=f"{destination}:{dst_port}",
                    protocol="HTTP",
                    evidence={"packet_index": index, "http_line": http_line or "Port 80 traffic"},
                    recommendation="Enforce HTTPS/TLS with HSTS and disable plaintext HTTP endpoints.",
                )
            elif 443 in (src_port, dst_port):
                protocol = "TLS"
                info = f"{src_port} -> {dst_port} [TLS/HTTPS {tcp.flags}]"

        elif packet.haslayer(UDP):
            udp = packet[UDP]
            src_port = int(udp.sport)
            dst_port = int(udp.dport)
            protocol = "UDP"
            info = f"{src_port} -> {dst_port}"

            if packet.haslayer(DNS) or 53 in (src_port, dst_port):
                protocol = "DNS"
                if packet.haslayer(DNSQR) and packet[DNSQR].qname:
                    qname = packet[DNSQR].qname.decode("utf-8", errors="replace").rstrip(".")
                    info = f"Query: {qname}"
                else:
                    info = f"DNS {src_port} -> {dst_port}"
        else:
            protocol = f"IP/{ip.proto}" if IP in packet else f"IPv6/{ip.nh}"

    summary = PacketSummary(
        index=index,
        source=source,
        destination=destination,
        protocol=protocol,
        length=len(packet),
        status=status,
        src_port=src_port,
        dst_port=dst_port,
        info=info,
    )
    return summary, finding


def analyze_pcap(pcap_path: Path, limit: int = 100) -> CaptureReport:
    """Analyze a PCAP file and return packet summaries, unique hosts, and findings."""
    packets = rdpcap(str(pcap_path), count=limit)
    summaries: list[PacketSummary] = []
    findings: list[Finding] = []
    hosts_seen: set[str] = set()

    for idx, pkt in enumerate(packets, start=1):
        summary, finding = summarize_packet(idx, pkt)
        summaries.append(summary)
        if summary.source != "N/A":
            hosts_seen.add(summary.source)
        if summary.destination != "N/A":
            hosts_seen.add(summary.destination)
        if finding is not None:
            findings.append(finding)

    return CaptureReport(
        filename=pcap_path.name,
        packets=summaries,
        hosts=sorted(hosts_seen),
        findings=findings,
    )


def inspect_pcap(pcap_path: Path, limit: int = 20) -> list[PacketSummary]:
    """Convenience helper returning only packet summaries from a PCAP file."""
    return analyze_pcap(pcap_path, limit=limit).packets
