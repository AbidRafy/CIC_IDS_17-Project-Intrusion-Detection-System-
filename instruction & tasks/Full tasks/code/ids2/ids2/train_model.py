# train_model_fixed.py
import numpy as np
import pandas as pd
from tensorflow.keras.models import Sequential
from tensorflow.keras.layers import Dense, Dropout, BatchNormalization
from tensorflow.keras.optimizers import Adam
from tensorflow.keras.regularizers import l2
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix, precision_score, recall_score
import joblib
import os

def create_better_dataset():
    """Create a dataset with MUCH clearer distinction between attacks and normal traffic"""
    print("📊 Creating improved training dataset...")
    
    n_samples = 100000
    n_features = 100
    
    X = np.random.randn(n_samples, n_features)
    
    # 95% benign, 5% attacks (more realistic)
    y = np.random.choice([0, 1, 2, 3, 4], n_samples, p=[0.95, 0.02, 0.01, 0.01, 0.01])
    
    for idx in range(n_samples):
        if y[idx] == 0:  # BENIGN - Make it VERY different from attacks
            # Normal web browsing patterns
            X[idx, 0] = np.random.uniform(1.0, 30.0)     # Longer duration (1-30 seconds)
            X[idx, 1] = np.random.randint(10, 100)       # Moderate packet count
            X[idx, 2] = np.random.randint(1000, 10000)   # Moderate bytes
            X[idx, 3] = np.random.uniform(100, 1000)     # Normal packet size
            X[idx, 4] = np.random.uniform(0, 0.1)        # Very low error rate
            
            # ALL attack markers MUST be 0 for benign
            for marker in [5, 6, 7, 8, 9, 90, 91, 92, 93]:
                X[idx, marker] = 0
                
            # Benign traffic has established connections
            X[idx, 10] = 1  # Established connection marker
            X[idx, 11] = np.random.uniform(0.7, 1.0)  # High success rate
            
        elif y[idx] == 1:  # DDoS - Make it EXTREME
            X[idx, 0] = np.random.uniform(0.01, 0.5)     # Very short duration
            X[idx, 1] = np.random.randint(10000, 100000) # Massive packet count
            X[idx, 2] = np.random.randint(1000000, 5000000) # Huge traffic
            X[idx, 3] = np.random.uniform(10, 50)        # Tiny packets
            X[idx, 4] = np.random.uniform(0.95, 1.0)     # Maximum error rate
            X[idx, 5] = 1                                # Attack marker
            X[idx, 90] = 1                               # DDoS pattern
            X[idx, 10] = 0  # No established connections
            
        elif y[idx] == 2:  # DoS - Make it EXTREME
            X[idx, 0] = np.random.uniform(0.001, 0.1)    # Ultra-short
            X[idx, 1] = np.random.randint(5000, 20000)   # High packet count
            X[idx, 2] = np.random.randint(500000, 2000000) # Large traffic
            X[idx, 3] = np.random.uniform(5, 20)         # Very small packets
            X[idx, 4] = np.random.uniform(0.98, 1.0)     # Near 100% error rate
            X[idx, 5] = 1                                # Attack marker
            X[idx, 91] = 1                               # DoS pattern
            X[idx, 10] = 0  # No established connections
            
        elif y[idx] == 3:  # PortScan - Make it VERY specific
            X[idx, 0] = np.random.uniform(0.0001, 0.01)  # Extremely short
            X[idx, 1] = np.random.randint(100, 1000)     # Many connection attempts
            X[idx, 2] = np.random.randint(100, 1000)     # Very little data
            X[idx, 3] = np.random.uniform(5, 15)         # Tiny packets
            X[idx, 4] = np.random.uniform(0.8, 0.95)     # High error rate
            X[idx, 7] = 1                                # Portscan marker
            X[idx, 92] = 1                               # PortScan pattern
            X[idx, 12] = np.random.randint(20, 100)      # Many different ports
            X[idx, 10] = 0  # No established connections
            
        elif y[idx] == 4:  # BruteForce - Make it specific
            X[idx, 0] = np.random.uniform(60.0, 300.0)   # Very long duration
            X[idx, 1] = np.random.randint(50, 200)       # Moderate attempts
            X[idx, 2] = np.random.randint(5000, 15000)   # Moderate data
            X[idx, 3] = np.random.uniform(80, 200)       # Normal packets
            X[idx, 4] = np.random.uniform(0.7, 0.9)      # High error rate (failed attempts)
            X[idx, 8] = 1                                # Bruteforce marker
            X[idx, 9] = np.random.randint(20, 50)        # Many failed attempts
            X[idx, 93] = 1                               # BruteForce pattern
            X[idx, 10] = 0  # No established connections
    
    return X, y

def create_model():
    """Create a simpler model"""
    model = Sequential([
        Dense(64, activation='relu', input_shape=(100,), kernel_regularizer=l2(0.001)),
        Dropout(0.3),
        
        Dense(32, activation='relu'),
        Dropout(0.2),
        
        Dense(16, activation='relu'),
        Dropout(0.1),
        
        Dense(5, activation='softmax')
    ])
    
    model.compile(
        optimizer=Adam(learning_rate=0.0001),
        loss='sparse_categorical_crossentropy',
        metrics=['accuracy']
    )
    
    return model

def train_model():
    """Train the improved model"""
    print("🎯 Training Improved Model...")
    
    # Create dataset
    X, y = create_better_dataset()
    
    # Split data
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    
    # Scale features
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)
    
    # Create label encoder
    label_encoder = LabelEncoder()
    y_train_encoded = label_encoder.fit_transform(y_train)
    y_test_encoded = label_encoder.transform(y_test)
    
    label_encoder.classes_ = np.array(['BENIGN', 'DDoS', 'DoS', 'PortScan', 'BruteForce'])
    
    # Create and train model
    model = create_model()
    
    print("🎯 Starting training...")
    history = model.fit(
        X_train_scaled, y_train_encoded,
        epochs=15,
        batch_size=128,
        validation_data=(X_test_scaled, y_test_encoded),
        verbose=1,
        class_weight={0: 0.95, 1: 10.0, 2: 15.0, 3: 15.0, 4: 15.0}  # Heavy weights on rare attacks
    )
    
    # Evaluate
    test_loss, test_acc = model.evaluate(X_test_scaled, y_test_encoded, verbose=0)
    
    y_pred_proba = model.predict(X_test_scaled, verbose=0)
    y_pred = np.argmax(y_pred_proba, axis=1)
    
    test_precision = precision_score(y_test_encoded, y_pred, average='weighted', zero_division=0)
    test_recall = recall_score(y_test_encoded, y_pred, average='weighted', zero_division=0)
    
    print(f"\n✅ Training Complete!")
    print(f"📊 Accuracy: {test_acc:.3f}")
    print(f"🎯 Precision: {test_precision:.3f}")
    print(f"🔍 Recall: {test_recall:.3f}")
    
    # Classification report
    print("\n📋 Classification Report:")
    print(classification_report(y_test_encoded, y_pred, 
                              target_names=label_encoder.classes_,
                              zero_division=0))
    
    # Check false positives
    benign_indices = y_test_encoded == 0
    false_positives = np.sum(y_pred[benign_indices] != 0)
    total_benign = np.sum(benign_indices)
    
    print(f"\n🔍 False Positive Analysis:")
    print(f"   Total benign samples: {total_benign}")
    print(f"   False positives: {false_positives}")
    print(f"   False positive rate: {false_positives/total_benign:.4f}")
    
    # Save everything
    os.makedirs('models', exist_ok=True)
    
    model.save('models/universal_model.h5')
    joblib.dump(scaler, 'models/universal_scaler.pkl')
    joblib.dump(label_encoder, 'models/universal_label_encoder.save')
    
    metadata = {
        'expected_features': X_train.shape[1],
        'class_names': label_encoder.classes_.tolist()
    }
    joblib.dump(metadata, 'models/model_metadata.pkl')
    
    print("\n💾 Model saved successfully!")
    
    # Test with known benign patterns
    print("\n🧪 Testing with known benign patterns...")
    benign_pattern = np.zeros((1, 100))
    benign_pattern[0, 0] = 15.0    # Long duration
    benign_pattern[0, 1] = 50      # Moderate packets
    benign_pattern[0, 2] = 5000    # Moderate bytes
    benign_pattern[0, 3] = 500     # Normal packet size
    benign_pattern[0, 4] = 0.05    # Low error rate
    benign_pattern[0, 10] = 1      # Established connection
    benign_pattern[0, 11] = 0.9    # High success rate
    
    benign_scaled = scaler.transform(benign_pattern)
    prediction = model.predict(benign_scaled, verbose=0)
    predicted_class = np.argmax(prediction, axis=1)
    predicted_label = label_encoder.classes_[predicted_class[0]]
    confidence = np.max(prediction)
    
    print(f"   Benign test pattern: {predicted_label} (confidence: {confidence:.3f})")
    
    return model, scaler, label_encoder

if __name__ == "__main__":
    train_model()