# ml_check.py: Check 13, a machine-learning model that reads a Windows program (or a
# PDF) and gives the chance that it's malware.
#
# The models come from EMBER2024 (https://github.com/FutureComputing4AI/EMBER2024),
# LightGBM classifiers trained on 2.6 million real files first seen on VirusTotal
# between Sep. 2023 and Dec. 2024. Each file is turned into ~2,500 numbers (its size,
# byte patterns, readable text, sections, imports, signature, ...) by ml/features.py,
# and the model turns those numbers into a probability.
#
# Why: the hand-written checks catch programs that look odd (encrypted, no imports,
# padded), but most malware programs look like ordinary programs on the outside. The
# model has seen millions of both kinds and picks up patterns no short rule can.
#
# If lightgbm or the other packages aren't installed, the check is just skipped and
# the rest of the scanner works as before.
import os

try:
    import numpy as np
    import lightgbm as lgb
    from ml.features import PEFeatureExtractor
    AVAILABLE = True
except Exception:                     # packages missing: Check 13 turns itself off
    AVAILABLE = False

MODEL_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ml")
MODEL_FILES = {"program": "EMBER2024_PE.model", "pdf": "EMBER2024_PDF.model"}
MAX_ML_SIZE = 60 * 1024 * 1024       # bigger files take too long to read; padded ones
                                     # are already caught by "Padded with junk"

# Probability -> points. A probability this high or higher gives these points.
# Chosen from heldout/'s scores (python3 ml_scores.py heldout, 2026-12-17):
#   unsigned programs: normal ones topped out at 0.92 (7-Zip, WinSW); at 0.93+ the
#     model caught ~25 of 33 malware
#   signed programs: normal ones topped out at 0.54; 7 of 12 malware were 0.70+
#   PDFs: normal ones were all under 0.01; 7 of 18 malware were 0.80+
THRESHOLDS = {
    "program":        [(0.97, 60), (0.93, 40)],
    "signed program": [(0.90, 60), (0.70, 40)],
    "pdf":            [(0.90, 50), (0.60, 35)],
}

_extractor = None
_models = {}


# Load the feature reader and a model the first time they're needed (takes ~1 second).
def _model(kind):
    global _extractor
    if _extractor is None:
        _extractor = PEFeatureExtractor()
    if kind not in _models:
        _models[kind] = lgb.Booster(model_file=os.path.join(MODEL_DIR, MODEL_FILES[kind]))
    return _models[kind]


# The model's chance (0.0 to 1.0) that data is malware, or None if it can't say.
# kind is "program" or "pdf".
def malwareChance(data, kind):
    if not AVAILABLE or len(data) > MAX_ML_SIZE:
        return None
    try:
        model = _model(kind)
        features = np.array(_extractor.feature_vector(data), dtype=np.float32)
        return float(model.predict([features])[0])
    except Exception:
        return None


# Check 13. isProgram/signed come from the analyzer's own PE parser, so the program
# model only runs on real Windows programs (not, say, a Mac program named .exe).
def checkMachineLearning(data, isProgram, signed):
    if isProgram:
        kind = "program"
    elif b"%PDF-" in data[:1024]:
        kind = "pdf"
    else:
        return None
    chance = malwareChance(data, kind)
    if chance is None:
        return None
    table = THRESHOLDS["signed program" if kind == "program" and signed else kind]
    for minimum, points in table:
        if chance >= minimum:
            what = "Windows programs" if kind == "program" else "PDFs"
            return {"title": "Machine-learning model says malware",
                    "detail": f"A model trained on millions of real {what} (EMBER2024) gives this a "
                              f"{round(chance * 100)}% chance of being malware, based on its structure, "
                              f"byte patterns and readable text.",
                    "points": points}
    return None
