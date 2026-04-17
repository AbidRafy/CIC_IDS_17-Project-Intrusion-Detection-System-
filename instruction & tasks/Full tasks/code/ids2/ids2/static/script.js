// DOM elements
const fileInput = document.getElementById('fileInput');
const fileName = document.getElementById('fileName');
const analyzeBtn = document.getElementById('analyzeBtn');
const loadingSection = document.getElementById('loadingSection');
const resultsSection = document.getElementById('resultsSection');
const resultContent = document.getElementById('resultContent');
const samplePredictions = document.getElementById('samplePredictions');
const errorMessage = document.getElementById('errorMessage');

// File selection handler
fileInput.addEventListener('change', function(e) {
    const file = e.target.files[0];
    if (file) {
        fileName.textContent = file.name;
        analyzeBtn.disabled = false;
        hideError();
    } else {
        fileName.textContent = 'No file selected';
        analyzeBtn.disabled = true;
    }
});

function showError(message) {
    errorMessage.textContent = message;
    errorMessage.style.display = 'block';
}

function hideError() {
    errorMessage.style.display = 'none';
}

async function uploadFile() {
    const file = fileInput.files[0];
    if (!file) {
        showError('Please select a PCAP file first!');
        return;
    }

    // Reset UI
    hideError();
    resultsSection.style.display = 'none';
    loadingSection.style.display = 'block';
    analyzeBtn.disabled = true;

    const formData = new FormData();
    formData.append('file', file);

    try {
        const response = await fetch('/upload', {
            method: 'POST',
            body: formData
        });

        if (!response.ok) {
            throw new Error(`Server error: ${response.status}`);
        }

        const data = await response.json();

        loadingSection.style.display = 'none';

        if (data.success) {
            showResults(data);
        } else {
            showError('Error: ' + (data.error || 'Unknown error'));
        }

    } catch (error) {
        loadingSection.style.display = 'none';
        showError('Upload failed: ' + error.message);
    } finally {
        analyzeBtn.disabled = false;
    }
}

function showResults(data) {
    resultContent.innerHTML = '';
    samplePredictions.innerHTML = '';

    const totalSequences = data.total_sequences || 0;
    const threatsFound = data.threats_found || {};
    const benignCount = data.benign_count || 0;
    const samplePredictionsData = data.sample_predictions || [];

    // Summary results
    const summaryHTML = `
        <div class="result-item">
            <strong>Total sequences analyzed:</strong> ${totalSequences}
        </div>
        <div class="result-item">
            <strong>Threats detected:</strong> ${Object.keys(threatsFound).length}
        </div>
        <div class="result-item">
            <strong>Benign sequences:</strong> ${benignCount}
        </div>
    `;
    resultContent.innerHTML = summaryHTML;

    // Threats found - only show if there are actual threats
    if (Object.keys(threatsFound).length > 0) {
        let threatsHTML = '<div class="result-item alert"><strong>🚨 Detected Threats:</strong></div>';
        for (const [attack, count] of Object.entries(threatsFound)) {
            threatsHTML += `
                <div class="result-item alert">
                    ${attack} <span class="alert-count">${count}</span>
                </div>
            `;
        }
        resultContent.innerHTML += threatsHTML;
    } else {
        resultContent.innerHTML += `
            <div class="success-message">
                ✅ No threats detected. Network traffic appears normal.
            </div>
        `;
    }

    // Sample predictions
    if (samplePredictionsData.length > 0) {
        let samplesHTML = '<h3>Sample Predictions:</h3>';
        samplePredictionsData.forEach((pred, index) => {
            const prediction = pred.prediction || 'Unknown';
            const isThreat = prediction !== 'BENIGN';
            const confidence = (pred.confidence || 0) * 100;
            
            samplesHTML += `
                <div class="sample-item ${isThreat ? 'alert' : ''}">
                    <strong>Sequence ${pred.sequence_id || index}:</strong> ${prediction}
                    <div>Confidence: ${confidence.toFixed(1)}%</div>
                    <div class="confidence-bar">
                        <div class="confidence-fill" style="width: ${confidence}%"></div>
                    </div>
                </div>
            `;
        });
        samplePredictions.innerHTML = samplesHTML;
    }

    resultsSection.style.display = 'block';
}

// Test connection on page load
async function testConnection() {
    try {
        const response = await fetch('/test');
        if (response.ok) {
            console.log('System test passed');
        }
    } catch (error) {
        console.warn('Test connection failed:', error);
    }
}

// Initialize
document.addEventListener('DOMContentLoaded', function() {
    testConnection();
});