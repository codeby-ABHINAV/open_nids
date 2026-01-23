# sensor/replay.py
import sys
import os

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scapy.all import rdpcap
from sensor.main import handle_packet

def replay_pcap(pcap_file):
    packets = rdpcap(pcap_file)
    for pkt in packets:
        handle_packet(pkt)

if __name__ == "__main__":
    replay_pcap("icmp_test.pcap")
