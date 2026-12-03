# Architecture and design notes

ThreatLens uses one shared Python detection package for both Streamlit and FastAPI.
The UI and API call the same `threatlens.engine.analyse()` function, reducing divergence.

## Data flow
1. User submits text and/or URL.
2. Text is classified by a locally trained TF-IDF + Logistic Regression pipeline.
3. URL is parsed locally and checked for structural warning indicators.
4. A transparent weighted heuristic combines the two scores.
5. The result is saved to a local SQLite database.
6. The user can export a PDF report.

## Offline guarantees
The core analysis path does not make HTTP requests. No third-party API keys are required.
Dependency installation requires internet once unless packages are already cached. After
installation and model training, the application runs locally without network access.

## Security boundaries
The application never visits submitted URLs. It does not scrape social-media accounts,
access private messages, or execute submitted content. Do not use it to make automated
blocking or enforcement decisions.
