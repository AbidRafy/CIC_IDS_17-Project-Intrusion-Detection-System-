# Artifacts – Ongoing Project Progress Report (Individual)

## Project Title:
**Deep Learning-based Intrusion Detection System (IDS) for Dynamic Network Security**

**Contributor:** Aashish Aryal

---

## 1. Research and Planning

At the beginning of the project, I focused on building an initial understanding of deep learning techniques for intrusion detection under modern network conditions. This involved in-depth research on current methods, tools, and challenges in IDS systems—especially those utilizing CNN and LSTM models.

I actively participated in discussions with team members to align our understanding and collaborated to create the initial draft of the project plan. I played a significant role in writing and revising the final project plan, ensuring our goals, methodology, and schedule were clearly outlined and feasible.

---

## 2. Dataset Selection and Acquisition

After reviewing several benchmark datasets such as **NSL-KDD** and **UNSW-NB15**, I recommended using the **CICIDS2017** dataset due to its comprehensive coverage of real-world network traffic and attack scenarios.

I was responsible for acquiring and cleaning the dataset. Its diversity and volume make it ideal for training deep learning models that can detect a wide range of threats.

---

## 3. Lab Environment Setup

To streamline the development process, I set up the project environment using **Anaconda** and **Jupyter Notebook**, allowing efficient dependency management and interactive development.

Installed core packages included:
- `pandas`
- `numpy`
- `scikit-learn`
- `tensorflow`
- `chardet`
- `joblib`

This setup supports development on low-memory devices (8GB RAM) and ensures reproducibility and compatibility.

---

## 4. Data Preprocessing – Algorithm and Implementation

One of my key contributions was designing a memory-efficient preprocessing pipeline for the CICIDS2017 dataset.

### Key Features:
- **Auto File Extraction & Encoding Detection**  
  Used `zipfile` and `chardet` to auto-extract and correctly load even malformed CSV files.

- **Data Cleaning**  
  - Replaced invalid numerical entries with `NaN` and imputed using the median.
  - Applied percentile clipping (1st to 99th) to handle outliers.
  - Cleaned categorical data into ASCII-safe text.

- **Normalization and Label Encoding**  
  - Normalized features using `RobustScaler` to reduce outlier impact.  
  - Encoded labels using `LabelEncoder`.

- **Sequential Data Generation**  
  - Used a **sliding window** approach (`TIMESTEPS = 10`) to generate time-series sequences suitable for LSTM training.

- **Chunked Processing for Low-Memory Devices**  
  - Handled dataset in chunks (`CHUNK_SIZE = 1000`) to support low-RAM systems.  
  - Saved intermediate results using `joblib`.

### Preprocessing Pipeline Overview:
1. Unzip and detect encoding of raw CSV files  
2. Read files in chunks to avoid memory overflow  
3. Clean numerical columns (convert, impute, clip)  
4. Encode categorical features  
5. Normalize features using `RobustScaler`  
6. Create time-series samples using sliding windows  
7. Save the processed data for model training

The modular and fault-tolerant script is reusable and scalable for various files within CICIDS2017.

---

## 5. Project Management and Collaboration

I ensured:
- **Regular GitHub Commits**  
  Maintained versioned scripts, logs, and organized folder structures.
  
- **Transparent Task Tracking**  
  Updated our **Kanban board** with real-time task progress.
  
- **Mentorship and Feedback Integration**  
  Regularly communicated progress to our mentor, incorporated feedback, and revised tasks accordingly.

---

## 6. Next Phase: Model Development

With preprocessing complete, the next major milestone involves developing the model training pipeline.

### Plan:
- Implement a **hybrid deep learning architecture** combining **CNN** and **LSTM**.
- Train it on the preprocessed **CICIDS2017** dataset.
- Evaluate using standard metrics:  
  **Accuracy**, **Precision**, **Recall**, **F1-Score**, and **Confusion Matrix**.
- Save the trained model and prepare it for **deployment** as part of the IDS pipeline.

---

*End of Report*
