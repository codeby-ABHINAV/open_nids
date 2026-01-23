# sensor/parser.py

from scapy.layers.inet import IP, TCP, UDP, ICMP


def parse_packet(packet):
    if IP not in packet:
        return None

    data = {
        "src_ip": packet[IP].src,
        "dst_ip": packet[IP].dst,
        "src_port": None,
        "dst_port": None,
        "protocol_name": None,
        "icmp_type": None,
        "tcp_flags": None   # 🔥 NEW
    }

    # TCP
    if TCP in packet:
        data["protocol_name"] = "TCP"
        data["src_port"] = packet[TCP].sport
        data["dst_port"] = packet[TCP].dport

        # Extract TCP flags (S, SA, A, F, etc.)
        data["tcp_flags"] = str(packet[TCP].flags)

        return data

    # UDP
    if UDP in packet:
        data["protocol_name"] = "UDP"
        data["src_port"] = packet[UDP].sport
        data["dst_port"] = packet[UDP].dport
        return data

    # ICMP
    if ICMP in packet:
        data["protocol_name"] = "ICMP"
        data["icmp_type"] = packet[ICMP].type
        return data

    return None
