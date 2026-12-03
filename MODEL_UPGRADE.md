# ThreatLens transformer upgrade

- Default classifier: Horizon-Labs/phishing-scam-detector-base (Hugging Face).
- Licence shown on its model card: Apache-2.0.
- First use requires internet to fetch model files; subsequent inference uses the local cache.
- The model emits legitimate, spam and fraud classes. ThreatLens maps fraud to a combined
  phishing/scam class because the checkpoint does not separately distinguish those subtypes.
- The displayed class distribution is a raw softmax output, not a calibrated real-world
  probability. Calibration requires a separate, representative labelled calibration set.
- Baseline TF-IDF model remains available via THREATLENS_MODEL_MODE=baseline.

No model can guarantee 100% accuracy. Evaluate on a held-out dataset that represents the
actual target distribution, including Indian English/Hinglish, UPI/KYC lures and benign
academic messages.
