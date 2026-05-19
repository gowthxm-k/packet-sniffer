import argparse
import datetime
import os

from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP, ICMP

# Create folders if not exist
os.makedirs("logs", exist_ok=True)

# Log file
log_file = f"logs/capture_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"

# Statistics
packet_count = 0
tcp_count = 0
udp_count = 0
icmp_count = 0


def process_packet(packet):

    global packet_count, tcp_count, udp_count, icmp_count

    packet_count += 1

    print("\n==============================")
    print(f"Packet Number: {packet_count}")

    # Check if packet has IP layer
    if packet.haslayer(IP):

        ip_layer = packet[IP]

        print(f"Source IP        : {ip_layer.src}")
        print(f"Destination IP   : {ip_layer.dst}")

        # TCP Protocol
        if packet.haslayer(TCP):

            tcp_count += 1

            tcp_layer = packet[TCP]

            print("Protocol         : TCP")
            print(f"Source Port      : {tcp_layer.sport}")
            print(f"Destination Port : {tcp_layer.dport}")

        # UDP Protocol
        elif packet.haslayer(UDP):

            udp_count += 1

            udp_layer = packet[UDP]

            print("Protocol         : UDP")
            print(f"Source Port      : {udp_layer.sport}")
            print(f"Destination Port : {udp_layer.dport}")

        # ICMP Protocol
        elif packet.haslayer(ICMP):

            icmp_count += 1

            print("Protocol         : ICMP")

        # Packet length
        print(f"Packet Length    : {len(packet)} bytes")

        # Packet summary
        print("\nPacket Summary:")
        print(packet.summary())

        # Statistics
        print("\n========== Statistics ==========")
        print(f"Total Packets : {packet_count}")
        print(f"TCP Packets   : {tcp_count}")
        print(f"UDP Packets   : {udp_count}")
        print(f"ICMP Packets  : {icmp_count}")


def main():

    parser = argparse.ArgumentParser(
        description="Python Packet Sniffer"
    )

    parser.add_argument(
        "-i",
        "--interface",
        help="Network interface name",
        required=False
    )

    parser.add_argument(
        "-f",
        "--filter",
        help="Packet filter (tcp/udp/icmp/port 80)",
        required=False
    )

    args = parser.parse_args()

    print("=" * 40)
    print("      PYTHON PACKET SNIFFER")
    print("=" * 40)

    print(f"Log File: {log_file}")

    try:

        sniff(
    iface=args.interface,
    filter="ip",
    prn=process_packet,
    store=False
)

    except KeyboardInterrupt:
        print("\nSniffer stopped.")

    except Exception as e:
        print(f"\nError: {e}")


if __name__ == "__main__":
    main()