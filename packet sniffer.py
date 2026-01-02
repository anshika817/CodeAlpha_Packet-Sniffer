from scapy.all import sniff, IP, TCP, UDP

# 1. This function runs every time a packet is captured
def process_packet(packet):
    # Check if the packet has an IP layer (the digital envelope)
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        proto = packet[IP].proto # This is a number representing the protocol
        
        # Determine the protocol name for readability
        protocol_name = "Other"
        if packet.haslayer(TCP): protocol_name = "TCP"
        elif packet.haslayer(UDP): protocol_name = "UDP"

        # Print the information to your screen
        print(f"[+] {protocol_name} | {src_ip} -> {dst_ip}")
        if packet.haslayer(TCP) and packet[TCP].payload:
            print(f"    Payload: {bytes(packet[TCP].payload)[:50]}") # Shows first 50 characters

# 2. Start the sniffer
print("Starting Network Sniffer... Press Ctrl+C to stop.")
# 'prn' tells Scapy which function to run for every packet
# 'store=0' ensures we don't clog up your computer's RAM
sniff(prn=process_packet, store=0)
