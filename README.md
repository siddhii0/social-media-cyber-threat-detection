# 🛡️ ThreatLens
### AI-Powered Social Media Cyber Threat Detection

<p align="center">
  <strong>Detect suspicious messages. Analyse risky URLs. Understand potential cyber threats.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.11-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.11">
  <img src="https://img.shields.io/badge/AI-NLP%20%7C%20ML-8A2BE2?style=for-the-badge" alt="AI NLP ML">
  <img src="https://img.shields.io/badge/Interface-Streamlit-FF4B4B?style=for-the-badge&logo=streamlit&logoColor=white" alt="Streamlit">
  <img src="https://img.shields.io/badge/Status-Academic%20Project-16A085?style=for-the-badge" alt="Academic Project">
</p>

<p align="center">
  <a href="#-overview">Overview</a> •
  <a href="#-features">Features</a> •
  <a href="#-architecture">Architecture</a> •
  <a href="#-technology-stack">Tech Stack</a> •
  <a href="#-installation--setup">Installation</a> •
  <a href="#-model-evaluation">Evaluation</a>
</p>

---

## 🔍 Overview

**ThreatLens** is an AI-powered cyber threat detection application designed to analyse suspicious social media messages, text content, URLs, and screenshots.

The application combines Natural Language Processing (NLP), machine learning, URL analysis, and Optical Character Recognition (OCR) to identify potentially harmful content and provide an understandable risk assessment.

It focuses on four main content categories:

- **Safe** — Content classified as legitimate.
- **Spam** — Unwanted or potentially misleading messages.
- **Phishing** — Content that may attempt to steal sensitive information.
- **Scam/Fraud** — Content associated with potentially fraudulent activity.

ThreatLens uses a hybrid detection approach that combines text classification and URL analysis to produce a consolidated risk assessment.

> **Project:** Social Media Cyber Threat Detection  
> **Application:** ThreatLens  
> **Developed by:** Siddhi Mishra and Sumit Mishra

## 🎯 Problem Statement

Social media platforms and digital communication channels are frequently used to distribute suspicious links, fraudulent offers, phishing messages, impersonation attempts, and spam.

Users may find it difficult to distinguish legitimate communication from potentially harmful content.

ThreatLens addresses this challenge by providing a single interface where users can submit suspicious content and receive an AI-assisted analysis.

### Objectives

1. Analyse user-submitted text using machine learning and NLP.
2. Identify suspicious URL structures and lexical patterns.
3. Extract text from uploaded screenshots using OCR.
4. Combine available detection signals into a consolidated risk score.
5. Classify content into understandable threat categories.
6. Maintain a local history of previous scans.
7. Generate downloadable PDF reports.
8. Provide an optional REST API for programmatic access.

## ✨ Features

| Feature | Description |
|---|---|
| 🧠 AI Text Detection | Analyses submitted text using a transformer-based classifier. |
| 🤖 ML Baseline | Uses TF-IDF features with Logistic Regression for text classification. |
| 🔗 URL Risk Analysis | Examines URL structure, host characteristics, and suspicious patterns. |
| 🖼️ Screenshot Analysis | Extracts text from uploaded screenshots using Tesseract OCR. |
| ⚡ Hybrid Risk Engine | Combines text and URL signals into one risk assessment. |
| 📊 Risk Classification | Assigns Low, Medium, or High risk levels. |
| 🗂️ Scan History | Stores scan records locally using SQLite. |
| 📄 PDF Reports | Generates downloadable scan reports. |
| 🔌 REST API | Provides optional API access through FastAPI. |
| 🧪 Automated Testing | Includes a Pytest-based test suite. |

## 🏗️ System Architecture

The application follows a modular architecture. The Streamlit interface receives user input and passes it to the relevant analysis components. The results are combined by the risk assessment engine and presented to the user.

```mermaid
flowchart TD
    A["User"] --> B["ThreatLens Interface"]
    B --> C{"Input Type"}
    C --> D["Text Content"]
    C --> E["URL"]
    C --> F["Screenshot"]
    F --> G["OCR Text Extraction"]
    G --> D
    D --> H["AI Text Classifier"]
    E --> I["URL Analysis Engine"]
    H --> J["Hybrid Risk Assessment"]
    I --> J
    J --> K["Risk Classification"]
    K --> L["Results Dashboard"]
    L --> M["SQLite Scan History"]
    L --> N["PDF Report"]
```

## 🔬 AI-Based Detection Pipeline

ThreatLens processes submitted content through a series of analysis stages.

```mermaid
flowchart TD
    A["Submitted Content"] --> B["Input Preprocessing"]
    B --> C{"Text Available?"}
    C -->|Yes| D["Text Classification"]
    C -->|No| E["Skip Text Analysis"]
    B --> F{"URL Available?"}
    F -->|Yes| G["URL Feature Extraction"]
    F -->|No| H["Skip URL Analysis"]
    D --> I["Text Threat Score"]
    G --> J["URL Risk Score"]
    E --> K["Available Signal Fusion"]
    H --> K
    I --> K
    J --> K
    K --> L["Risk Assessment"]
    L --> M["Final Category and Risk Level"]
```

### 1. Text Classification

The text analysis component uses a transformer-based classifier:

- Model checkpoint: `Horizon-Labs/phishing-scam-detector-base`
- Framework: Hugging Face Transformers
- Deep learning backend: PyTorch

The application maps supported model labels into the ThreatLens categories:

- Legitimate → Safe
- Spam → Spam
- Fraud → Phishing / Scam

Generic labels such as `LABEL_0` are not treated as reliable category names.

### 2. Machine Learning Baseline

A traditional machine learning baseline is also included:

- Word-level TF-IDF features
- Character-level TF-IDF features
- Balanced Logistic Regression
- Four classification categories: Safe, Spam, Phishing, and Scam/Fraud

This baseline provides a measurable evaluation reference for the project.

### 3. URL Risk Analysis

The URL analysis component examines structural and lexical indicators, including:

- IP addresses used as hosts
- Brand impersonation patterns
- Punycode and internationalised domain indicators
- URL shorteners
- High-abuse top-level domains
- Non-HTTPS authentication lures
- Redirect-related patterns
- Suspicious keywords
- URL entropy and structural characteristics

The URL is analysed as submitted. The application does not open or execute the submitted link.

### 4. Screenshot Text Extraction

Users can upload screenshots containing suspicious messages or links.

The OCR component uses:

- Tesseract OCR
- Pillow for image processing

Extracted text is combined with manually submitted text for analysis.

## ⚖️ Hybrid Risk Assessment

When both text and URL information are available, ThreatLens combines their scores using a weighted approach.

**Risk fusion formula:**

\[
R = 0.65T + 0.35U
\]

Where:

- \(R\) = Combined risk score
- \(T\) = Text threat score
- \(U\) = URL risk score

The application also applies score floors so that a strong risk signal from one source is not hidden by a lower score from the other.

| Available Input | Risk Assessment |
|---|---|
| Text and URL | Weighted combination with risk floors |
| URL only | URL risk score |
| Text only | Text threat score |

### Risk Levels

| Risk Level | Score Range | Interpretation |
|---|---:|---|
| 🟢 Low | Below 35 | Lower detected risk |
| 🟠 Medium | 35–64 | Requires caution and review |
| 🔴 High | 65 and above | Stronger suspicious indicators detected |

The risk score is an assessment generated by the application's detection logic. It is not a guarantee that content is safe or malicious.

## 🧰 Technology Stack

| Category | Technologies |
|---|---|
| Programming Language | Python 3.11 |
| Frontend | Streamlit |
| Machine Learning | Scikit-learn |
| Deep Learning | PyTorch |
| NLP / Transformers | Hugging Face Transformers |
| Feature Extraction | TF-IDF |
| Classification | Logistic Regression |
| URL Analysis | tldextract, bundled public suffix list |
| OCR | Tesseract OCR, Pillow |
| Database | SQLite |
| API | FastAPI |
| PDF Generation | ReportLab |
| Testing | Pytest |
| Environment Management | Astral UV |

## 📈 Model Evaluation

The following results are from the **TF-IDF + Logistic Regression baseline model**, evaluated on a held-out test set.

### Dataset Summary

| Metric | Value |
|---|---:|
| Total dataset rows | 209 |
| Deduplicated rows | 209 |
| Training rows | 167 |
| Testing rows | 42 |

### Class Distribution

| Class | Samples |
|---|---:|
| Safe | 65 |
| Spam | 45 |
| Phishing | 53 |
| Scam/Fraud | 46 |

### Evaluation Results

| Metric | Result |
|---|---:|
| Test Accuracy | **95.24%** |
| Test Macro F1-score | **95.45%** |
| Test Weighted F1-score | **95.32%** |
| 5-Fold CV Accuracy | **90.44% ± 3.34%** |
| 5-Fold CV Macro F1-score | **90.12% ± 3.46%** |

**Important:** These metrics represent the TF-IDF + Logistic Regression baseline only. They are not transformer-model evaluation results.

The dataset is relatively small, so these results should be interpreted with that limitation in mind. Further evaluation on larger, more diverse, and independently collected datasets would help assess generalisation.

## 📁 Project Structure

```text
ThreatLens/
│
├── .streamlit/
│   └── config.toml
│
├── data/
│   └── Dataset and supporting data files
│
├── models/
│   └── metrics.json
│
├── scripts/
│   └── train_models.py
│
├── tests/
│   └── Automated test files
│
├── threatlens/
│   ├── Text analysis modules
│   ├── URL analysis modules
│   ├── Risk assessment modules
│   ├── Storage modules
│   └── Report generation modules
│
├── app.py
├── api.py
├── requirements.txt
├── run_windows.bat
├── run_unix.sh
├── ARCHITECTURE.md
├── UV_SETUP.md
├── MODEL_UPGRADE.md
├── FALSE_POSITIVE_PATCH.md
└── README.md
```

## 💻 Installation & Setup

### Prerequisites

Install the following before running the application:

- Python 3.11
- Git
- Astral UV
- Tesseract OCR (required for screenshot text extraction)

### Step 1 — Clone the Repository

```powershell
git clone https://github.com/siddhii0/social-media-cyber-threat-detection.git
```

### Step 2 — Open the Project Folder

```powershell
cd social-media-cyber-threat-detection
```

### Step 3 — Create a Virtual Environment

```powershell
uv venv --python 3.11 .venv
```

### Step 4 — Install Dependencies

```powershell
uv pip install --python .venv\Scripts\python.exe -r requirements.txt
```

### Step 5 — Run ThreatLens

```powershell
.venv\Scripts\python.exe -m streamlit run app.py
```

The Streamlit application will display a local URL in the terminal. Open that URL in your browser.

### Alternative — Windows Launcher

The project also includes a Windows launcher:

```powershell
.\run_windows.bat
```

## 🧪 Testing

Run the automated test suite from the project directory:

```powershell
.venv\Scripts\python.exe -m pytest -v
```

The tests cover supported application components and help verify that changes do not break existing functionality.

## 🏋️ Training the Baseline Model

To train the TF-IDF and Logistic Regression baseline:

```powershell
.venv\Scripts\python.exe scripts\train_models.py
```

The training script uses the project's configured dataset and training pipeline.

## 🔌 Optional REST API

ThreatLens includes an optional FastAPI application.

Start the API server using:

```powershell
.venv\Scripts\python.exe -m uvicorn api:app --host 127.0.0.1 --port 8000
```

The API runs locally at:

`http://127.0.0.1:8000`

API documentation, when enabled by the FastAPI application, is available at:

`http://127.0.0.1:8000/docs`

## 🔐 Security & Privacy Considerations

ThreatLens is designed as a local content-analysis application.

- Submitted URLs are analysed structurally; they are not opened or executed by the URL analysis component.
- Scan history is stored locally using SQLite.
- Screenshot analysis extracts text for processing.
- The application does not automatically access or monitor a user's social media account.
- The application does not currently query a live threat-intelligence feed or external URL reputation service.

Avoid submitting passwords, private messages containing sensitive personal information, or confidential data.

## ⚠️ Limitations & Future Improvements

### Current Limitations

- Model performance depends on the quality and diversity of the available training data.
- The baseline evaluation dataset is relatively small.
- OCR accuracy can vary depending on screenshot quality, text clarity, and image resolution.
- URL analysis is based on structural and lexical indicators rather than live reputation checks.
- Detection results are indicative and may include false positives or false negatives.
- ThreatLens analyses content submitted by the user; it does not automatically monitor social media platforms.

### Future Enhancements

- Expand the dataset with more diverse and up-to-date threat examples.
- Evaluate the transformer model using a separate labelled test dataset.
- Integrate trusted threat-intelligence and URL reputation services.
- Add multilingual content analysis.
- Improve OCR support for different languages and image qualities.
- Introduce explainable AI to make classification decisions easier to understand.
- Explore browser-extension integration.
- Develop additional analytics for identifying recurring threat patterns.

## 🎓 Academic Project Information

| Detail | Information |
|---|---|
| Project Title | Social Media Cyber Threat Detection |
| Application Name | ThreatLens |
| Project Type | AI / Machine Learning / Cybersecurity |
| Interface | Streamlit |
| Programming Language | Python |
| Developers | Siddhi Mishra and Sumit Mishra |

## 👩‍💻 Contributors

**Siddhi Mishra** · **Sumit Mishra**

Developed as an academic project focused on applying artificial intelligence and machine learning techniques to cyber threat detection.



---

<p align="center">
  <strong>THREATLENS</strong><br>
  <em>Analyse smarter. Detect suspicious patterns. Stay aware.</em>
</p>
