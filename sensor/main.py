# sensor/main.py

from sensor.sniffer import start_sniff
from sensor.parser import parse_packet
from sensor.connection_logger import log_connection

from detection.portscan import detect_port_scan
from detection.ssh_bruteforce import detect_ssh_bruteforce
from detection.new_device import detect_new_device

from alerts.alert_manager import raise_alert


def handle_packet(packet):
    parsed = parse_packet(packet)
    if not parsed:
        return

    # A1: Log every connection
    log_connection(parsed)

    src_ip = parsed.get("src_ip")
    dst_port = parsed.get("dst_port")
    protocol = parsed.get("protocol_name")

    # A3: New device detection
    if detect_new_device(src_ip):
        raise_alert(
            "New Device Detected",
            src_ip,
            "Previously unseen device appeared in network",
            severity="Medium"
        )

    # Existing detections
    if protocol == "TCP" and dst_port:
        if detect_port_scan(src_ip, dst_port):
            raise_alert(
                "Port Scan Detected",
                src_ip,
                "Multiple ports scanned",
                severity="High"
            )

        if dst_port == 22:
            if detect_ssh_bruteforce(src_ip):
                raise_alert(
                    "SSH Brute Force Detected",
                    src_ip,
                    "Multiple SSH login attempts",
                    severity="High"
                )


if __name__ == "__main__":
    print("[*] Starting Open-NIDS Sensor...")
    start_sniff(handle_packet)
