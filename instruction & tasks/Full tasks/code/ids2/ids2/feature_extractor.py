# feature_extractor.py
import numpy as np
import pandas as pd
from scapy.all import rdpcap, Ether, IP, TCP, UDP, ICMP
from collections import defaultdict
import warnings
warnings.filterwarnings('ignore')

def extract_universal_features(pcap_path, max_packets=10000):
    """Extract features that match training patterns"""
    print(f"🔍 Extracting features from {pcap_path}...")
    
    try:
        packets = rdpcap(pcap_path)
        print(f"📦 Total packets: {len(packets)}")
        
        if len(packets) == 0:
            raise ValueError("PCAP file is empty")
        
        flow_stats = defaultdict(lambda: {
            'packets': 0, 'bytes': 0, 'start_time': None, 'end_time': None,
            'syn_count': 0, 'ack_count': 0, 'rst_count': 0, 'fin_count': 0,
            'src_ips': set(), 'dst_ips': set(), 'src_ports': set(), 'dst_ports': set()
        })
        
        # Process packets
        for packet in packets[:max_packets]:
            try:
                if IP in packet:
                    ip = packet[IP]
                    src_ip = ip.src
                    dst_ip = ip.dst
                    proto = ip.proto
                    
                    flow_key = f"{src_ip}_{dst_ip}_{proto}"
                    flow = flow_stats[flow_key]
                    
                    # Update statistics
                    flow['packets'] += 1
                    flow['bytes'] += len(packet)
                    flow['src_ips'].add(src_ip)
                    flow['dst_ips'].add(dst_ip)
                    
                    if flow['start_time'] is None:
                        flow['start_time'] = packet.time
                    flow['end_time'] = packet.time
                    
                    # TCP analysis
                    if TCP in packet:
                        tcp = packet[TCP]
                        flow['src_ports'].add(tcp.sport)
                        flow['dst_ports'].add(tcp.dport)
                        flags = tcp.flags
                        if flags & 0x02: flow['syn_count'] += 1
                        if flags & 0x10: flow['ack_count'] += 1
                        if flags & 0x04: flow['rst_count'] += 1
                        if flags & 0x01: flow['fin_count'] += 1
                    
                    elif UDP in packet:
                        udp = packet[UDP]
                        flow['src_ports'].add(udp.sport)
                        flow['dst_ports'].add(udp.dport)
                        
            except Exception:
                continue
        
        # Extract features matching training patterns
        all_features = []
        
        for flow_key, stats in flow_stats.items():
            if stats['packets'] > 0:
                duration = max(0.001, (stats['end_time'] - stats['start_time']) if stats['start_time'] else 0.1)
                avg_packet_size = stats['bytes'] / stats['packets'] if stats['packets'] > 0 else 0
                
                # Base features (0-9)
                features = [
                    duration,                           # feature_0
                    stats['packets'],                   # feature_1
                    stats['bytes'],                     # feature_2
                    avg_packet_size,                    # feature_3
                    stats['syn_count'],                 # feature_4
                    0,                                  # feature_5 (attack marker - set later)
                    stats['rst_count'],                 # feature_6
                    0,                                  # feature_7 (portscan marker - set later)
                    len(stats['src_ports']),            # feature_8 (bruteforce marker)
                    len(stats['dst_ports']),            # feature_9
                ]
                
                # Additional features (10-89)
                features.extend([
                    len(stats['src_ips']),              # feature_10
                    len(stats['dst_ips']),              # feature_11
                    stats['syn_count'] / max(1, stats['packets']),  # feature_12
                    stats['rst_count'] / max(1, stats['packets']),  # feature_13
                    stats['bytes'] / max(1, duration),  # feature_14
                    stats['packets'] / max(1, duration),  # feature_15
                ])
                
                # Pad to 100 features
                while len(features) < 100:
                    features.append(0.0)
                
                # Set attack pattern markers (90-93)
                features[90] = 1 if (stats['packets'] > 1000 and duration < 5.0) else 0  # DDoS
                features[91] = 1 if (duration < 0.5 and stats['bytes'] > 50000) else 0   # DoS
                features[92] = 1 if (stats['syn_count'] > 50 and avg_packet_size < 100) else 0  # PortScan
                features[93] = 1 if (duration > 30.0 and 20 < stats['packets'] < 200) else 0  # BruteForce
                
                # Set attack markers based on patterns
                if features[90] == 1: features[5] = 1  # DDoS attack marker
                if features[91] == 1: features[5] = 1  # DoS attack marker  
                if features[92] == 1: features[7] = 1  # PortScan marker
                if features[93] == 1: features[8] = 1  # BruteForce marker
                
                all_features.append(features)
        
        # Create DataFrame
        feature_columns = [f'feature_{i}' for i in range(100)]
        df = pd.DataFrame(all_features, columns=feature_columns)
        
        print(f"✅ Extracted {len(df)} flow records")
        return df
        
    except Exception as e:
        print(f"❌ Feature extraction failed: {e}")
        raise

def preprocess_features(features_df, scaler, expected_features=100):
    """Preprocess features for model prediction"""
    # Handle different dimensions
    n_samples, n_features = features_df.shape
    
    if n_features < expected_features:
        padding = np.zeros((n_samples, expected_features - n_features))
        features_df = np.hstack((features_df, padding))
    elif n_features > expected_features:
        features_df = features_df[:, :expected_features]
    
    # Scale features
    return scaler.transform(features_df)