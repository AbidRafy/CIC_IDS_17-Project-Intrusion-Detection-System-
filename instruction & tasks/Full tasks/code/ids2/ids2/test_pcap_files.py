# test_pcap_files.py
import numpy as np
from tensorflow.keras.models import load_model
import joblib
from feature_extractor import extract_universal_features
import os

def test_pcap_file(pcap_path, expected_class="BENIGN"):
    """Test a PCAP file with the model"""
    print(f"\n🔍 Testing: {os.path.basename(pcap_path)}")
    print(f"   Expected: {expected_class}")
    
    try:
        # Load model components
        model = load_model('models/trained_model.h5')
        scaler = joblib.load('models/scaler.pkl')
        label_encoder = joblib.load('models/label_encoder.save')
        
        # Extract features from PCAP
        features_df = extract_universal_features(pcap_path)
        
        # Preprocess features
        X_processed = scaler.transform(features_df.values)
        
        # Make predictions
        predictions = model.predict(X_processed, verbose=0)
        predicted_classes = np.argmax(predictions, axis=1)
        predicted_labels = label_encoder.inverse_transform(predicted_classes)
        confidence_scores = np.max(predictions, axis=1)
        
        # Analyze results
        unique_labels, counts = np.unique(predicted_labels, return_counts=True)
        result = dict(zip(unique_labels, counts))
        
        print(f"   📦 Total sequences: {len(predictions)}")
        print(f"   📊 Predictions: {result}")
        
        # Check if matches expected class
        if expected_class in result and len(result) == 1:
            print(f"   ✅ SUCCESS: All sequences predicted as {expected_class}")
            return True
        else:
            print(f"   ❌ FAILURE: Unexpected predictions")
            for i, (label, confidence) in enumerate(zip(predicted_labels, confidence_scores)):
                if i < 5:  # Show first 5 predictions
                    print(f"      Sequence {i}: {label} (confidence: {confidence:.3f})")
            return False
            
    except Exception as e:
        print(f"   ❌ ERROR: {str(e)}")
        return False

def analyze_feature_patterns(pcap_path):
    """Analyze the feature patterns in a PCAP file"""
    print(f"\n📊 Analyzing features in: {os.path.basename(pcap_path)}")
    
    try:
        features_df = extract_universal_features(pcap_path)
        
        # Check for attack patterns
        portscan_indicator = features_df['feature_92'].mean() > 0.5
        ddos_indicator = features_df['feature_90'].mean() > 0.5
        dos_indicator = features_df['feature_91'].mean() > 0.5
        bruteforce_indicator = features_df['feature_93'].mean() > 0.5
        attack_marker = features_df['feature_5'].mean() > 0.5
        established_connections = features_df['feature_10'].mean() > 0.5
        
        print(f"   PortScan pattern: {portscan_indicator}")
        print(f"   DDoS pattern: {ddos_indicator}")
        print(f"   DoS pattern: {dos_indicator}")
        print(f"   BruteForce pattern: {bruteforce_indicator}")
        print(f"   General attack marker: {attack_marker}")
        print(f"   Established connections: {established_connections}")
        
        # Show key features
        print(f"\n   Key feature averages:")
        print(f"     Duration: {features_df['feature_0'].mean():.3f}")
        print(f"     Packet count: {features_df['feature_1'].mean():.1f}")
        print(f"     Total bytes: {features_df['feature_2'].mean():.1f}")
        print(f"     Avg packet size: {features_df['feature_3'].mean():.1f}")
        print(f"     Error rate: {features_df['feature_4'].mean():.3f}")
        
    except Exception as e:
        print(f"   ❌ Feature analysis failed: {str(e)}")

if __name__ == "__main__":
    print("🧪 Testing PCAP files with the new model...")
    
    # Test your PCAP files
    pcap_files = [
        ("minimal_safe.pcap", "BENIGN"),
        ("ultra_safe_browsing.pcap", "BENIGN"), 
        ("truly_normal.pcap", "BENIGN"),
        ("simple_normal.pcap", "BENIGN"),
        ("ultra_safe.pcap", "BENIGN")
    ]
    
    results = []
    for pcap_file, expected in pcap_files:
        if os.path.exists(pcap_file):
            success = test_pcap_file(pcap_file, expected)
            results.append((pcap_file, success))
            
            # Analyze features to understand why
            analyze_feature_patterns(pcap_file)
        else:
            print(f"\n⚠️  File not found: {pcap_file}")
    
    # Summary
    print("\n" + "="*50)
    print("📋 TEST SUMMARY:")
    print("="*50)
    
    success_count = sum(1 for _, success in results if success)
    total_count = len(results)
    
    for pcap_file, success in results:
        status = "✅ PASS" if success else "❌ FAIL"
        print(f"{status}: {pcap_file}")
    
    print(f"\nOverall: {success_count}/{total_count} tests passed")
    
    if success_count == total_count:
        print("🎉 ALL TESTS PASSED! The model is working correctly.")
    else:
        print("\n🔧 For failed tests, check the feature patterns above.")
        print("   The PCAP files might still contain patterns that look like attacks.")