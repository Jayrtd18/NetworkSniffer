from scapy.all import IP, TCP, UDP, Raw, sniff
from colorama import Fore, Style
import datetime

count = 0

def process_packet(packet):
    global count
    count += 1

    print("\n" + "="*50)
    print(Fore.YELLOW + f"Packet No: {count}")
    print(Fore.YELLOW + "Time:", datetime.datetime.now())

    # IP Layer
    if packet.haslayer(IP):
        ip_layer = packet[IP]
        print(Fore.CYAN + f"Source IP: {ip_layer.src}")
        print(Fore.CYAN + f"Destination IP: {ip_layer.dst}")
        print(Fore.MAGENTA + f"Protocol: {ip_layer.proto}")

    # TCP Layer
    if packet.haslayer(TCP):
        tcp_layer = packet[TCP]
        print(Fore.GREEN + f"Source Port: {tcp_layer.sport}")
        print(Fore.GREEN + f"Destination Port: {tcp_layer.dport}")

    # UDP Layer
    elif packet.haslayer(UDP):
        udp_layer = packet[UDP]
        print(Fore.BLUE + f"Source Port: {udp_layer.sport}")
        print(Fore.BLUE + f"Destination Port: {udp_layer.dport}")

    # Payload
    if packet.haslayer(Raw):
        payload = packet[Raw].load
        print(Fore.WHITE + f"Payload: {payload[:50]}")

        if b"HTTP" in payload:
            print(Fore.RED + "⚠ HTTP Packet Detected!")

    print("="*50)


print(Fore.YELLOW + "Sniffing started... \n")

sniff(prn=process_packet, store=False, count=5)

print(Fore.GREEN + "\nSniffing completed!")