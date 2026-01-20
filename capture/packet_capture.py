#!/usr/bin/env python3
"""
DHCP Packet Capture Module
Captures DHCP packets using Scapy and saves to CSV
"""

from scapy.all import sniff, DHCP, BOOTP, IP, Ether
import csv
import os
from datetime import datetime

def setup_data_directory():
    """Create data directory if it doesn't exist"""
    if not os.path.exists("../data"):
        os.makedirs("../data")

def capture_dhcp(packet):
    """
    Callback function to process captured DHCP packets
    Extracts relevant features and saves to CSV
    """
    if packet.haslayer(DHCP) and packet.haslayer(BOOTP):
        try:
            # Extract DHCP packet features
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            op_code = packet[BOOTP].op
            your_ip = str(packet[BOOTP].yiaddr) if packet[BOOTP].yiaddr else "0.0.0.0"
            server_ip = str(packet[BOOTP].siaddr) if packet[BOOTP].siaddr else "0.0.0.0"
            gateway_ip = str(packet[BOOTP].giaddr) if packet[BOOTP].giaddr else "0.0.0.0"
            transaction_id = packet[BOOTP].xid
            
            # Additional features for better detection
            src_mac = packet[Ether].src if packet.haslayer(Ether) else "00:00:00:00:00:00"
            src_ip = packet[IP].src if packet.haslayer(IP) else "0.0.0.0"
            
            # Write to CSV
            with open("../data/dhcp_packets.csv", "a", newline="") as f:
                writer = csv.writer(f)
                writer.writerow([
                    timestamp,
                    op_code,
                    your_ip,
                    server_ip,
                    gateway_ip,
                    transaction_id,
                    src_mac,
                    src_ip
                ])
            
            print(f"[{timestamp}] DHCP packet captured: OP={op_code}, XID={transaction_id}")
            
        except Exception as e:
            print(f"Error processing packet: {e}")

def initialize_csv():
    """Initialize CSV file with headers"""
    setup_data_directory()
    
    if not os.path.exists("../data/dhcp_packets.csv"):
        with open("../data/dhcp_packets.csv", "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow([
                "timestamp",
                "op_code",
                "your_ip", 
                "server_ip",
                "gateway_ip",
                "transaction_id",
                "src_mac",
                "src_ip"
            ])

def start_capture(interface=None):
    """
    Start capturing DHCP packets
    Args:
        interface: Network interface to capture on (None for all)
    """
    print("Starting DHCP packet capture...")
    print("Press Ctrl+C to stop")
    
    initialize_csv()
    
    try:
        # Capture DHCP packets (ports 67 and 68)
        sniff(
            filter="udp and (port 67 or port 68)",
            prn=capture_dhcp,
            iface=interface,
            store=0  # Don't store packets in memory
        )
    except KeyboardInterrupt:
        print("\nCapture stopped by user")
    except Exception as e:
        print(f"Error during capture: {e}")

if __name__ == "__main__":
    start_capture()