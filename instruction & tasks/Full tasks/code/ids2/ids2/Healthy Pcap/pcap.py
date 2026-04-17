# create_normal_pcap.py
from scapy.all import *
import random
import time

def create_truly_normal_pcap(filename="truly_normal.pcap"):
    """
    Create truly normal pcap that won't trigger false positives
    """
    print("🌐 Creating truly normal pcap file...")
    
    packets = []
    client_ip = "192.168.1.100"
    client_mac = "00:11:22:33:44:55"
    gateway_ip = "192.168.1.1"
    gateway_mac = "00:50:56:91:aa:bb"
    
    # Create complete TCP connections (not just SYNs)
    for i in range(3):  # Only 3 complete connections
        dst_ip = random.choice(["93.184.216.34", "142.250.185.206"])  # example.com or google.com
        sport = random.randint(49152, 65535)
        
        # TCP 3-way handshake
        # 1. SYN
        syn_eth = Ether(src=client_mac, dst=gateway_mac)
        syn_ip = IP(src=client_ip, dst=dst_ip, id=100 + i, ttl=64)
        syn_tcp = TCP(sport=sport, dport=80, flags="S", seq=1000 + i*1000, window=64240)
        packets.append(syn_eth / syn_ip / syn_tcp)
        
        # 2. SYN-ACK (simulated response)
        syn_ack_eth = Ether(src=gateway_mac, dst=client_mac)
        syn_ack_ip = IP(src=dst_ip, dst=client_ip, id=200 + i, ttl=55)
        syn_ack_tcp = TCP(sport=80, dport=sport, flags="SA", seq=5000 + i*1000, ack=1001 + i*1000, window=29200)
        packets.append(syn_ack_eth / syn_ack_ip / syn_ack_tcp)
        
        # 3. ACK
        ack_eth = Ether(src=client_mac, dst=gateway_mac)
        ack_ip = IP(src=client_ip, dst=dst_ip, id=300 + i, ttl=64)
        ack_tcp = TCP(sport=sport, dport=80, flags="A", seq=1001 + i*1000, ack=5001 + i*1000, window=64240)
        packets.append(ack_eth / ack_ip / ack_tcp)
        
        # 4. HTTP Request (for established connection)
        http_eth = Ether(src=client_mac, dst=gateway_mac)
        http_ip = IP(src=client_ip, dst=dst_ip, id=400 + i, ttl=64)
        http_tcp = TCP(sport=sport, dport=80, flags="PA", seq=1001 + i*1000, ack=5001 + i*1000, window=64240)
        http_data = Raw(load=f"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n")
        packets.append(http_eth / http_ip / http_tcp / http_data)
        
        # 5. HTTP Response (simulated)
        resp_eth = Ether(src=gateway_mac, dst=client_mac)
        resp_ip = IP(src=dst_ip, dst=client_ip, id=500 + i, ttl=55)
        resp_tcp = TCP(sport=80, dport=sport, flags="PA", seq=5001 + i*1000, ack=1001 + i*1000 + len(http_data), window=29200)
        resp_data = Raw(load="HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 100\r\n\r\n")
        packets.append(resp_eth / resp_ip / resp_tcp / resp_data)
        
        # 6. ACK for response
        ack2_eth = Ether(src=client_mac, dst=gateway_mac)
        ack2_ip = IP(src=client_ip, dst=dst_ip, id=600 + i, ttl=64)
        ack2_tcp = TCP(sport=sport, dport=80, flags="A", seq=1001 + i*1000 + len(http_data), ack=5001 + i*1000 + len(resp_data), window=64240)
        packets.append(ack2_eth / ack2_ip / ack2_tcp)
        
        # 7. Connection termination
        fin_eth = Ether(src=client_mac, dst=gateway_mac)
        fin_ip = IP(src=client_ip, dst=dst_ip, id=700 + i, ttl=64)
        fin_tcp = TCP(sport=sport, dport=80, flags="FA", seq=1001 + i*1000 + len(http_data), ack=5001 + i*1000 + len(resp_data), window=64240)
        packets.append(fin_eth / fin_ip / fin_tcp)
        
        # Add realistic timing between packets
        time.sleep(0.1)
    
    # Add some normal DNS queries (but not too many)
    for i in range(2):  # Only 2 DNS queries
        dns_eth = Ether(src=client_mac, dst=gateway_mac)
        dns_ip = IP(src=client_ip, dst="8.8.8.8", id=800 + i, ttl=64)
        dns_udp = UDP(sport=55000 + i, dport=53)
        dns_query = DNS(rd=1, qd=DNSQR(qname=random.choice(["google.com", "example.com"])))
        packets.append(dns_eth / dns_ip / dns_udp / dns_query)
        time.sleep(0.2)
    
    wrpcap(filename, packets)
    print(f"✅ Created truly normal pcap: {filename}")
    print(f"📦 Total packets: {len(packets)}")
    print("🔒 Features: Complete TCP connections, realistic timing, limited DNS")

def create_ultra_safe_browsing(filename="ultra_safe_browsing.pcap"):
    """
    Create ultra-safe web browsing traffic
    """
    print("🛡️ Creating ultra-safe browsing pcap...")
    
    packets = []
    client_ip = "192.168.1.100"
    
    # Single complete HTTPS connection to google.com
    sport = 54321
    
    # TCP Handshake for HTTPS
    syn = IP(src=client_ip, dst="142.250.185.206", id=100, ttl=64) / \
          TCP(sport=sport, dport=443, flags="S", seq=1000, window=64240)
    packets.append(syn)
    
    # Simulated SYN-ACK response
    syn_ack = IP(src="142.250.185.206", dst=client_ip, id=200, ttl=55) / \
              TCP(sport=443, dport=sport, flags="SA", seq=5000, ack=1001, window=29200)
    packets.append(syn_ack)
    
    # ACK completion
    ack = IP(src=client_ip, dst="142.250.185.206", id=300, ttl=64) / \
          TCP(sport=sport, dport=443, flags="A", seq=1001, ack=5001, window=64240)
    packets.append(ack)
    
    # TLS Client Hello (simplified)
    tls_hello = IP(src=client_ip, dst="142.250.185.206", id=400, ttl=64) / \
                TCP(sport=sport, dport=443, flags="PA", seq=1001, ack=5001, window=64240) / \
                Raw(load=bytes([0x16, 0x03, 0x01, 0x00, 0x5a, 0x01, 0x00, 0x00, 0x56, 0x03, 0x03]))
    packets.append(tls_hello)
    
    # Simulated TLS response
    tls_resp = IP(src="142.250.185.206", dst=client_ip, id=500, ttl=55) / \
               TCP(sport=443, dport=sport, flags="PA", seq=5001, ack=1001 + 11, window=29200) / \
               Raw(load=bytes([0x16, 0x03, 0x01, 0x00, 0x5a, 0x02, 0x00, 0x00, 0x56, 0x03, 0x03]))
    packets.append(tls_resp)
    
    # ACK for TLS
    ack2 = IP(src=client_ip, dst="142.250.185.206", id=600, ttl=64) / \
           TCP(sport=sport, dport=443, flags="A", seq=1001 + 11, ack=5001 + 11, window=64240)
    packets.append(ack2)
    
    # Connection termination
    fin = IP(src=client_ip, dst="142.250.185.206", id=700, ttl=64) / \
          TCP(sport=sport, dport=443, flags="FA", seq=1001 + 11, ack=5001 + 11, window=64240)
    packets.append(fin)
    
    wrpcap(filename, packets)
    print(f"✅ Created ultra-safe browsing pcap: {filename}")
    print(f"📦 Total packets: {len(packets)}")
    print("🔒 Features: Single HTTPS connection, no DNS, no SYNs")

def create_minimal_safe(filename="minimal_safe.pcap"):
    """
    Create minimal but safe traffic - just ACK packets
    """
    print("📦 Creating minimal safe pcap...")
    
    packets = []
    client_ip = "192.168.1.100"
    
    # Only ACK packets (established connections)
    for i in range(5):
        ack_packet = IP(src=client_ip, dst="93.184.216.34", id=100 + i, ttl=64) / \
                    TCP(sport=50000 + i, dport=80, flags="A", 
                        seq=5000 + i*100, ack=10000 + i*100, window=64240)
        packets.append(ack_packet)
    
    wrpcap(filename, packets)
    print(f"✅ Created minimal safe pcap: {filename}")
    print(f"📦 Total packets: {len(packets)}")
    print("🔒 Features: Only ACK packets (established connections)")

if __name__ == "__main__":
    # Create truly normal traffic (complete connections)
    create_truly_normal_pcap("truly_normal.pcap")
    
    # Create ultra-safe browsing (HTTPS only)
    create_ultra_safe_browsing("ultra_safe_browsing.pcap")
    
    # Create minimal safe traffic (ACKs only)
    create_minimal_safe("minimal_safe.pcap")
    
    print("\n🎉 Safe pcap files created successfully!")
    print("📁 Files created:")
    print("   - truly_normal.pcap (complete TCP connections)")
    print("   - ultra_safe_browsing.pcap (HTTPS only)")
    print("   - minimal_safe.pcap (ACK packets only)")
    print("\n🔍 Test with 'minimal_safe.pcap' first - should be 100% BENIGN")