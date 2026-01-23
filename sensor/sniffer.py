# sensor/sniffer.py
from scapy.all import sniff

INTERFACE = "eth0"  

def start_sniff(packet_handler):
    sniff(
        iface=INTERFACE,
        prn=packet_handler,
        store=False
    )
