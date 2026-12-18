# Offline ML Training & Validation Plan

## Current Model Status
The active classifier (`nsa-mlp-v1.1-heuristic-baseline` in `src/neural_ai.c`) uses **manually engineered heuristic weights**. It is **not** trained on a production malware/benign dataset, and its softmax output is an uncalibrated relative risk score combined with deterministic evidence in `src/detector.c`.

## Planned Genuine Training Pipeline (Offline, Reproducible)
1. **Dataset Curation (Safe & Labelled):**
   - Benign corpus: diverse standard binaries (ELF/PE), source files, documents, compressed archives, and media files.
   - Threat corpus: inert security test vectors, benign-repacked PE/ELF fixtures, and verified malware metadata feature vectors extracted in an isolated offline sandbox (never executing samples).
2. **Strict Separation of Splits:**
   - Stratified 70% train / 15% validation / 15% held-out test split, deduplicated by SHA-256 so identical samples never leak across splits.
3. **Training & Calibration:**
   - Train the 8 -> 10 -> 3 MLP using cross-entropy loss with L2 regularization and class weighting to penalize false positives on normal binaries.
   - Apply post-hoc temperature scaling / Platt calibration on the validation set before claiming calibrated probabilities.
4. **Export & Versioning:**
   - Export frozen weights to a versioned C header (`src/model_weights_vX.h`) alongside measured precision, recall, F1, and false-positive rate on the held-out test split.
