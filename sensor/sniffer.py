from scapy.all import sniff

def start_sniff(packet_handler):
    sniff(
        iface="eth1",      # LAN side only
        prn=packet_handler,
        store=False
    )
