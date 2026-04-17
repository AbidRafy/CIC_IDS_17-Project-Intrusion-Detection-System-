# app.py
from flask import Flask, request, jsonify, render_template
from flask_cors import CORS
import pandas as pd
import numpy as np
from tensorflow.keras.models import load_model
import joblib
import os
import tempfile
import traceback
from feature_extractor import extract_universal_features, preprocess_features
import warnings
warnings.filterwarnings('ignore')

app = Flask(__name__)
CORS(app)

# Global variables for model components
model = None
scaler = None
label_encoder = None
metadata = None

def load_model_components():
    """Load model components"""
    global model, scaler, label_encoder, metadata
    
    try:
        print("🧠 Loading AI Model Components...")
        
        model = load_model('models/trained_model.h5')
        scaler = joblib.load('models/scaler.pkl')
        label_encoder = joblib.load('models/label_encoder.save')
        metadata = joblib.load('models/model_metadata.pkl')
        
        print("✅ Model loaded successfully!")
        print(f"🤖 Model input shape: {model.input_shape}")
        print(f"📊 Expected features: {metadata['expected_features']}")
        print(f"🔤 Classes: {label_encoder.classes_}")
        
    except Exception as e:
        print(f"❌ Failed to load model: {e}")
        print("💡 Run: python train_model.py first")
        raise

def analyze_predictions(predictions):
    """Analyze model predictions and separate threats from benign traffic"""
    predicted_classes = np.argmax(predictions, axis=1)
    predicted_labels = label_encoder.inverse_transform(predicted_classes)
    confidence_scores = np.max(predictions, axis=1)
    
    # Separate threats from benign traffic
    threats_found = {}
    benign_count = 0
    
    for label in predicted_labels:
        if label == "BENIGN":
            benign_count += 1
        else:
            threats_found[label] = threats_found.get(label, 0) + 1
    
    # Sample predictions
    sample_predictions = []
    for i in range(min(5, len(predictions))):
        sample_predictions.append({
            'sequence_id': i,
            'prediction': predicted_labels[i],
            'confidence': float(confidence_scores[i])
        })
    
    return {
        'threats_found': threats_found,
        'benign_count': benign_count,
        'total_sequences': len(predictions)
    }, sample_predictions

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/test')
def test_endpoint():
    """Test endpoint"""
    return jsonify({
        'success': True,
        'message': 'System is working!',
        'model_loaded': model is not None,
        'classes': label_encoder.classes_.tolist() if label_encoder else []
    })

@app.route('/upload', methods=['POST'])
def upload_file():
    """Handle PCAP file upload"""
    pcap_path = None
    
    try:
        if 'file' not in request.files:
            return jsonify({'error': 'No file uploaded'}), 400
        
        file = request.files['file']
        if file.filename == '':
            return jsonify({'error': 'No file selected'}), 400
        
        if not file.filename.lower().endswith(('.pcap', '.pcapng')):
            return jsonify({'error': 'Please upload a .pcap or .pcapng file'}), 400
        
        print(f"📁 Processing: {file.filename}")
        
        # Save uploaded file
        with tempfile.NamedTemporaryFile(delete=False, suffix='.pcap') as tmp_file:
            file.save(tmp_file.name)
            pcap_path = tmp_file.name
        
        # Extract features
        features_df = extract_universal_features(pcap_path)
        
        # Preprocess features
        X_processed = preprocess_features(features_df.values, scaler, metadata['expected_features'])
        
        # Make predictions
        predictions = model.predict(X_processed, verbose=0)
        
        # Analyze results
        analysis_results, sample_predictions = analyze_predictions(predictions)
        
        response_data = {
            'success': True,
            'total_sequences': analysis_results['total_sequences'],
            'threats_found': analysis_results['threats_found'],
            'benign_count': analysis_results['benign_count'],
            'sample_predictions': sample_predictions,
            'message': 'Analysis completed successfully'
        }
        
        return jsonify(response_data)
        
    except Exception as e:
        print(f"❌ Error: {str(e)}")
        traceback.print_exc()
        return jsonify({'error': f'Analysis failed: {str(e)}'}), 500
        
    finally:
        # Cleanup
        if pcap_path and os.path.exists(pcap_path):
            try:
                os.unlink(pcap_path)
            except:
                pass

if __name__ == '__main__':
    # Create necessary directories
    os.makedirs('models', exist_ok=True)
    os.makedirs('templates', exist_ok=True)
    os.makedirs('static', exist_ok=True)
    os.makedirs('test_pcaps', exist_ok=True)
    
    # Load model components
    try:
        load_model_components()
        print("🚀 Network Intrusion Detection System Ready!")
        print("🌐 Server: http://localhost:5000")
    except Exception as e:
        print(f"❌ System initialization failed: {e}")
    
    app.run(debug=True, port=5000, host='0.0.0.0')