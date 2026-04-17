# test_model.py
import numpy as np
from tensorflow.keras.models import load_model
import joblib

# Load the model
model = load_model('models/trained_model.h5')
scaler = joblib.load('models/scaler.pkl')
label_encoder = joblib.load('models/label_encoder.save')

# Test with a known benign pattern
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

print(f"Prediction: {predicted_label} (confidence: {confidence:.3f})")
print("Should be: BENIGN")