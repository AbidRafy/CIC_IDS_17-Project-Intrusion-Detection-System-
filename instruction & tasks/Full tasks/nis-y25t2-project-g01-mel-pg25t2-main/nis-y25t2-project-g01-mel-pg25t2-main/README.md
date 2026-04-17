# COIT20265 Capstone Project

- Unit: COIT20265
- Mentor: Mohamed Mohamed
- Student1: Aashish ARYAL (12235407)
- Student2: FUAD IBNE JASHIM FARHAD (12267796)
- Student3: Md Mehedi Hasan Santo (12267320)
# IDS Project – CNN + LSTM Intrusion Detection System

## 📌 Overview

This project implements a *Hybrid Intrusion Detection System (IDS)* using *CNN + LSTM* models.
It processes raw network traffic (.pcap files), converts them into labeled flows, trains a deep learning model, and tests on real traffic data.
Finally, it provides an *alert system* that displays detected attacks.

---

## 📂 Project Structure



IDS_Project/
│
├── data/
│   ├── raw/
│   │   ├── GeneratedLabelledFlows.zip   # Original dataset (zipped)
│   │   ├── dos.pcap                     # Sample DoS attack PCAP
│   │   ├── bruteforce.pcap              # Sample Brute Force attack PCAP
│   │
│   ├── extracted/                       # Created by Script 1 (dataset extraction)
│   ├── processed/                       # Created by Script 1 (cleaned dataset)
│   ├── flows/                           # Created by Script 3 (PCAP to flows)
│
├── scripts/
│   ├── 1_data_preprocessing.py          # Loads, cleans, processes dataset
│   ├── 2_model_training.py              # CNN + LSTM model training
│   ├── 3_pcap_conversion.py             # Converts PCAP to flows
│   ├── 4_real_traffic_testing.py        # Tests trained model on real traffic
│   ├── 5_alert_system.py                # Displays detected attack details
