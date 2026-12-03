 <div align="center">

# 🛡️ THREATLENS
### SOCIAL MEDIA CYBER THREAT DETECTION

**AI-Powered Detection • Intelligent Risk Analysis • Digital Safety**

An intelligent cybersecurity application that analyses suspicious messages, URLs and screenshots to identify potential phishing, spam and online scams.

<br/>

[![Python](https://img.shields.io/badge/Python-3.11-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Streamlit](https://img.shields.io/badge/Streamlit-Application-FF4B4B?style=for-the-badge&logo=streamlit&logoColor=white)](https://streamlit.io/)
[![PyTorch](https://img.shields.io/badge/PyTorch-Deep%20Learning-EE4C2C?style=for-the-badge&logo=pytorch&logoColor=white)](https://pytorch.org/)
[![Hugging Face](https://img.shields.io/badge/Hugging%20Face-Transformers-FFD21E?style=for-the-badge&logo=huggingface&logoColor=black)](https://huggingface.co/)

<br/>

**Developed by Siddhi Mishra & Sumit Mishra**

*MCA Academic Capstone Project · Artificial Intelligence & Cybersecurity*

<br/>

[ Explore the Project](#-project-overview) · [ Architecture](#-system-architecture) · [ Installation](#-getting-started) · [ GitHub](https://github.com/siddhii0/social-media-cyber-threat-detection)

</div>

---

## ◈ PROJECT OVERVIEW

### Turning suspicious digital content into actionable risk insights.

Social media and online communication have made digital interactions easier, but they have also created opportunities for phishing, fraudulent messages, impersonation and spam.

**ThreatLens** is an AI-powered cyber threat detection application that examines user-submitted digital content and identifies potentially suspicious patterns.

By combining contextual text classification, traditional machine learning, URL feature analysis and screenshot-based OCR, the application provides a consolidated view of potential cyber threats.

### What makes ThreatLens useful?

| Capability | Description |
|:---|:---|
| 🤖 Intelligent Text Analysis | Analyses messages using a transformer-based classifier and ML fallback |
| 🔗 URL Intelligence | Examines domain and URL characteristics for suspicious indicators |
| 📸 Screenshot Analysis | Extracts readable text from uploaded screenshots using OCR |
| ⚖️ Hybrid Risk Assessment | Combines available text and URL risk scores |
| 🚦 Risk Classification | Categorises results into Low, Medium and High risk |
| 📊 Scan History | Maintains previous analysis records |
| 📄 PDF Reporting | Generates downloadable scan reports |
| ⚡ REST API | Offers an optional FastAPI interface |

---

## ◈ SYSTEM ARCHITECTURE

The application follows a modular architecture. Each input type is processed by the appropriate analysis component before the available results are passed to the risk assessment engine.

### 01 — End-to-End Application Architecture

```mermaid
flowchart TB
    USER(["👤 USER"])

    subgraph FRONTEND["PRESENTATION LAYER"]
        UI["Streamlit Web Application"]
        INPUT["Input Management"]
    end

    subgraph PROCESS["INPUT PROCESSING LAYER"]
        TEXT["Text / Message"]
        URL["URL Input"]
        IMAGE["Screenshot Upload"]
        OCR["Tesseract OCR"]
    end

    subgraph DETECTION["THREAT DETECTION LAYER"]
        ENGINE["Text Detection Engine"]
        TRANS["ModernBERT Classifier"]
        BASE["TF-IDF + Logistic Regression"]
        URLENGINE["URL Feature Analysis"]
    end

    subgraph INTELLIGENCE["RISK ASSESSMENT LAYER"]
        FUSION["Hybrid Risk Fusion"]
        CLASS["Risk Categorisation"]
    end

    subgraph OUTPUT["OUTPUT & STORAGE LAYER"]
        RESULT["Analysis Dashboard"]
        DB[("SQLite Scan History")]
        PDF["PDF Report Generator"]
    end

    USER --> UI
    UI --> INPUT
    INPUT --> TEXT
    INPUT --> URL
    INPUT --> IMAGE

    IMAGE --> OCR
    OCR --> TEXT

    TEXT --> ENGINE
    ENGINE --> TRANS
    ENGINE --> BASE
    URL --> URLENGINE

    TRANS --> FUSION
    BASE --> FUSION
    URLENGINE --> FUSION

    FUSION --> CLASS
    CLASS --> RESULT

    RESULT --> DB
    RESULT --> PDF

    style USER fill:#172554,stroke:#38bdf8,color:#ffffff
    style UI fill:#172554,stroke:#38bdf8,color:#ffffff
    style ENGINE fill:#312e81,stroke:#a78bfa,color:#ffffff
    style URLENGINE fill:#713f12,stroke:#fbbf24,color:#ffffff
    style FUSION fill:#164e63,stroke:#22d3ee,color:#ffffff
    style CLASS fill:#312e81,stroke:#a78bfa,color:#ffffff
    style DB fill:#334155,stroke:#94a3b8,color:#ffffff
```

### 02 — AI & Threat Detection Pipeline

A closer look at how different input types are analysed.

```mermaid
flowchart TD
    A["USER SUBMITS CONTENT"] --> B{"INPUT TYPE"}

    B -->|"Message / Text"| C["TEXT PREPROCESSING"]
    B -->|"Screenshot"| D["IMAGE PROCESSING"]
    B -->|"URL"| E["URL FEATURE EXTRACTION"]

    D --> F["OCR TEXT EXTRACTION"]
    F --> C

    C --> G["TEXT DETECTION ENGINE"]

    G --> H{"TRANSFORMER AVAILABLE?"}

    H -->|"YES"| I["MODERNBERT CLASSIFICATION"]
    H -->|"NO / FALLBACK"| J["TF-IDF + LOGISTIC REGRESSION"]

    I --> K["TEXT RISK SCORE"]
    J --> K

    E --> L["URL ANALYSIS RULES"]
    L --> M["URL RISK SCORE"]

    K --> N["RISK ASSESSMENT"]
    M --> N

    N --> O["FINAL RISK CLASSIFICATION"]

    O --> P["LOW RISK"]
    O --> Q["MEDIUM RISK"]
    O --> R["HIGH RISK"]

    style I fill:#312e81,stroke:#a78bfa,color:#fff
    style J fill:#1e3a8a,stroke:#60a5fa,color:#fff
    style L fill:#713f12,stroke:#fbbf24,color:#fff
    style N fill:#164e63,stroke:#22d3ee,color:#fff
```

*The traditional ML classifier is a fallback path when the transformer is unavailable; the two text classifiers are not necessarily executed together for every scan.*

### 03 — Risk Assessment Engine

The risk assessment component combines the available analysis scores to generate a final risk level.

```mermaid
flowchart TD
    A["TEXT RISK SCORE"] --> C["HYBRID RISK FUSION"]
    B["URL RISK SCORE"] --> C

    C --> D["WEIGHTED SCORE CALCULATION"]

    D --> E["RISK SCORE FLOOR CHECKS"]

    E --> F["FINAL RISK SCORE"]

    F --> G{"RISK LEVEL"}

    G -->|"0–34"| H["🟢 LOW"]
    G -->|"35–64"| I["🟡 MEDIUM"]
    G -->|"65–100"| J["🔴 HIGH"]

    H --> K["RESULT GENERATION"]
    I --> K
    J --> K

    K --> L["DASHBOARD"]
    K --> M["SCAN HISTORY"]
    K --> N["PDF REPORT"]

    style C fill:#164e63,stroke:#22d3ee,color:#fff
    style F fill:#312e81,stroke:#a78bfa,color:#fff
    style H fill:#14532d,stroke:#4ade80,color:#fff
    style I fill:#713f12,stroke:#fbbf24,color:#fff
    style J fill:#7f1d1d,stroke:#f87171,color:#fff
```

### Risk Calculation

When both text and URL risk scores are available:

\[
R = (0.65 \times T) + (0.35 \times U)
\]

Where:

- \(R\) = Combined risk score
- \(T\) = Text risk score
- \(U\) = URL risk score

Additional score floors prevent a severe signal from one analysis path from being masked by a lower score from the other.

<div align="center">

| RISK SCORE | CLASSIFICATION |
|:---:|:---:|
| 🟢 **0–34** | LOW RISK |
| 🟡 **35–64** | MEDIUM RISK |
| 🔴 **65–100** | HIGH RISK |

</div>

When only one input type is available, its corresponding risk score is used.

---

## ◈ DETECTION TECHNOLOGIES

### 🧠 AI-Powered Text Classification

ThreatLens uses two text classification approaches:

**Transformer-Based Classification**

- Hugging Face checkpoint: `Horizon-Labs/phishing-scam-detector-base`
- ModernBERT-based contextual text analysis.
- Maps supported labels into application-level classifications.
- Maps legitimate content to Safe, spam to Spam and fraud-related content to Phishing / Scam.

**Traditional Machine Learning**

- Word-level and character-level TF-IDF.
- Balanced Logistic Regression classifier.
- Supports Safe, Spam, Phishing and Scam/Fraud dataset labels.
- Provides a local baseline and fallback path.

### 🔗 URL Threat Analysis

The URL engine examines structural and lexical characteristics of submitted links.

| Indicator | Purpose |
|---|---|
| Raw IP Hosts | Identifies URLs using IP addresses as hosts |
| Brand Impersonation | Examines suspicious brand-related patterns |
| Punycode | Detects internationalised domain indicators |
| Shortened URLs | Identifies common URL-shortening patterns |
| Suspicious TLDs | Examines high-abuse domain extensions |
| HTTPS Indicators | Checks for non-HTTPS authentication lures |
| Redirect Patterns | Examines redirect-related URL patterns |
| Suspicious Keywords | Identifies potentially misleading URL terms |
| URL Entropy | Examines unusual URL character patterns |

### 📸 Screenshot Text Extraction

The OCR module uses Tesseract and Pillow to:

1. Accept an uploaded screenshot.
2. Extract readable English text.
3. Combine extracted text with manually entered text, where supplied.
4. Send the resulting text for threat analysis.

---

## ◈ MODEL PERFORMANCE

### Traditional ML Baseline Evaluation

The following metrics belong to the **TF-IDF + Logistic Regression baseline model**, not the ModernBERT transformer.

<div align="center">

| EVALUATION METRIC | RESULT |
|:---|:---:|
| Dataset Samples | **209** |
| Training Samples | **167** |
| Testing Samples | **42** |
| Test Accuracy | **95.24%** |
| Macro F1 Score | **95.45%** |
| Weighted F1 Score | **95.32%** |
| 5-Fold CV Accuracy | **90.44%** |
| 5-Fold CV Macro F1 | **90.12%** |

</div>

### Dataset Distribution

```mermaid
pie showData
    title Baseline Dataset Distribution
    "Safe — 65" : 65
    "Spam — 45" : 45
    "Phishing — 53" : 53
    "Scam/Fraud — 46" : 46
```

<sub>Evaluation is based on 209 deduplicated samples, with a 167/42 train-test split. The dataset is relatively small, so these results should not be interpreted as guaranteed real-world performance.</sub>

---

## ◈ TECHNOLOGY STACK

<div align="center">

### Languages & Frameworks

![Python](https://img.shields.io/badge/Python-3776AB?style=flat-square&logo=python&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-FF4B4B?style=flat-square&logo=streamlit&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white)

### Artificial Intelligence & Machine Learning

![PyTorch](https://img.shields.io/badge/PyTorch-EE4C2C?style=flat-square&logo=pytorch&logoColor=white)
![Hugging Face](https://img.shields.io/badge/Transformers-FFD21E?style=flat-square&logo=huggingface&logoColor=black)
![Scikit Learn](https://img.shields.io/badge/Scikit--learn-F7931E?style=flat-square&logo=scikitlearn&logoColor=white)

### Data, Storage & Processing

![SQLite](https://img.shields.io/badge/SQLite-003B57?style=flat-square&logo=sqlite&logoColor=white)
![Pillow](https://img.shields.io/badge/Pillow-3776AB?style=flat-square)
![Tesseract](https://img.shields.io/badge/Tesseract_OCR-4285F4?style=flat-square)

### Development & Testing

![Pytest](https://img.shields.io/badge/Pytest-0A9EDC?style=flat-square&logo=pytest&logoColor=white)
![Uvicorn](https://img.shields.io/badge/Uvicorn-499848?style=flat-square)
![UV](https://img.shields.io/badge/Astral_UV-DE5FE9?style=flat-square)

</div>

---

## ◈ PROJECT STRUCTURE

```text
SOCIAL-MEDIA-CYBER-THREAT-DETECTION/
│
├── .streamlit/             # Application configuration
│
├── data/                   # Project datasets
│
├── models/
│   └── metrics.json        # Baseline evaluation metrics
│
├── scripts/
│   └── train_models.py     # Model training
│
├── tests/                  # Automated test cases
│
├── threatlens/
│   ├── engine.py           # Main detection engine
│   ├── url_features.py     # URL analysis
│   ├── storage.py          # SQLite storage
│   └── reports.py          # PDF report generation
│
├── app.py                  # Streamlit application
├── api.py                  # FastAPI application
│
├── requirements.txt        # Project dependencies
├── run_windows.bat         # Windows launcher
├── run_unix.sh             # Unix launcher
│
├── ARCHITECTURE.md         # Architecture documentation
├── MODEL_UPGRADE.md        # Model upgrade notes
├── FALSE_POSITIVE_PATCH.md # False-positive notes
├── UV_SETUP.md             # Environment setup notes
│
└── README.md
```

---

## ◈ GETTING STARTED

### Prerequisites

- Python 3.11
- Windows, macOS or Linux
- Internet access for initial dependency and model setup

### 01 — Clone Repository

```powershell
git clone https://github.com/siddhii0/social-media-cyber-threat-detection.git
```

### 02 — Navigate to Project

```powershell
cd social-media-cyber-threat-detection
```

### 03 — Launch Application

**Windows — Recommended**

```powershell
.\run_windows.bat
```

The launcher handles environment setup, dependency installation, baseline model preparation and application startup.

**Manual Installation**

```powershell
uv venv --python 3.11 .venv

uv pip install --python .venv\Scripts\python.exe -r requirements.txt

.venv\Scripts\python.exe -m streamlit run app.py
```

---

## ◈ TESTING & API

### 🧪 Run Test Suite

```powershell
.venv\Scripts\python.exe -m pytest -v
```

### ⚡ Optional REST API

Start the API:

```powershell
.venv\Scripts\python.exe -m uvicorn api:app --host 127.0.0.1 --port 8000
```

API documentation:

`http://127.0.0.1:8000/docs`

---

## ◈ SECURITY & LIMITATIONS

- Analyses user-submitted content; it does not automatically monitor social media accounts.
- Submitted URLs are analysed without being opened or executed.
- Live threat-intelligence feeds are not currently integrated.
- Initial dependency and transformer model setup may require internet access.
- OCR accuracy depends on screenshot quality and readability.
- False positives and false negatives are possible.
- A Low Risk result does not guarantee that content is safe.

---

## ◈ FUTURE SCOPE

| Enhancement | Objective |
|---|---|
| 🌐 Threat Intelligence | Integrate trusted external threat-intelligence sources |
| 🌍 Multilingual Detection | Expand beyond English-language analysis |
| 🧠 Explainable AI | Improve transparency of classification decisions |
| 📈 Dataset Expansion | Improve model evaluation using larger datasets |
| 🔍 Advanced Image Analysis | Enhance screenshot and image-based detection |
| ☁️ Cloud Deployment | Improve accessibility and scalability |

---

## ◈ DEVELOPED BY

<div align="center">

### 👩‍💻 Siddhi Mishra & Sumit Mishra

**MASTER OF COMPUTER APPLICATIONS**

Artificial Intelligence · Machine Learning · Cybersecurity

<br/>

**THREATLENS**

*See the threat. Understand the risk. Stay safer online.*

<br/>

[![GitHub](https://img.shields.io/badge/VIEW_PROJECT_ON_GITHUB-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/siddhii0/social-media-cyber-threat-detection)

</div>

---

<div align="center">

<sub>Built with Python, Artificial Intelligence and a focus on digital safety.</sub>

</div>
