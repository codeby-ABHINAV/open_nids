# sensor/main.py

from scapy.layers.inet import IP, ICMP
from scapy.layers.l2 import ARP

from sensor.sniffer import start_sniff
from sensor.parser import parse_packet
from sensor.connection_logger import log_connection
from sensor.asset_inventory import update_asset

from detection.portscan import detect_port_scan
from detection.ssh_bruteforce import detect_ssh_bruteforce
from detection.new_device import detect_new_device
from detection.icmp_ping_sweep import detect_ping_sweep
from detection.syn_flood import detect_syn_flood

from alerts.alert_manager import raise_alert


def handle_packet(packet):

    # ==================================================
    # 🚫 IGNORE ARP NOISE
    # ==================================================
    if packet.haslayer(ARP):
        return

    # ==================================================
    # 🔥 ICMP HANDLING (PING SWEEP)
    # ==================================================
    if packet.haslayer(ICMP) and packet.haslayer(IP):
        icmp_type = packet[ICMP].type

        # ICMP Echo Request
        if icmp_type == 8:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst

            if detect_ping_sweep(src_ip, dst_ip, icmp_type):
                raise_alert(
                    "ICMP Ping Sweep Detected",
                    src_ip,
                    "Multiple ICMP echo requests to different hosts",
                    severity="Medium"
                )

    # ==================================================
    # 🔒 PARSE PACKET (CORE PIPELINE)
    # ==================================================
    parsed = parse_packet(packet)
    if not parsed:
        return

    # ==================================================
    # 🧾 LOGGING & ASSET TRACKING
    # ==================================================
    log_connection(parsed)
    update_asset(parsed)

    src_ip = parsed.get("src_ip")
    dst_port = parsed.get("dst_port")
    protocol = parsed.get("protocol_name")
    tcp_flags = parsed.get("tcp_flags")

    # ==================================================
    # 🆕 NEW DEVICE DETECTION
    # ==================================================
    if src_ip and detect_new_device(src_ip):
        raise_alert(
            "New Device Detected",
            src_ip,
            "Previously unseen device appeared in network",
            severity="Medium"
        )

    # ==================================================
    # 🚨 TCP-BASED ATTACK DETECTIONS
    # ==================================================
    if protocol == "TCP" and dst_port:

        # 🔥 TCP SYN Flood Detection
        if tcp_flags == "S":
            if detect_syn_flood(src_ip):
                raise_alert(
                    "TCP SYN Flood Detected",
                    src_ip,
                    "Excessive SYN packets detected",
                    severity="High"
                )

        # 🔥 Port Scan Detection
        if detect_port_scan(src_ip, dst_port):
            raise_alert(
                "Port Scan Detected",
                src_ip,
                "Multiple ports probed from same source",
                severity="High"
            )

        # 🔥 SSH Brute Force Detection
        if dst_port == 22 and detect_ssh_bruteforce(src_ip):
            raise_alert(
                "SSH Brute Force Detected",
                src_ip,
                "Multiple SSH login attempts",
                severity="High"
            )


if __name__ == "__main__":
    print("[*] Starting Open-NIDS Sensor...")
    start_sniff(handle_packet)
