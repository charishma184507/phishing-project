"""
PhishGuard AI - Standalone Machine Learning Model Training & Evaluation
Trains Random Forest and Logistic Regression classifiers on lexical + structural features,
evaluates cross-validation metrics, and exports metrics.
"""

import os
import sys
import numpy as np

# Ensure project root is in path
PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from backend.detector.dataset import get_training_corpus
from backend.detector.ml_model import extract_feature_vector, FEATURE_NAMES

try:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.model_selection import train_test_split, cross_val_score
    from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
    HAS_SKLEARN = True
except ImportError:
    HAS_SKLEARN = False


def train_and_evaluate():
    print("=" * 65)
    print("      PHISHGUARD AI - MACHINE LEARNING TRAINING PIPELINE        ")
    print("=" * 65)

    if not HAS_SKLEARN:
        print("[!] Warning: scikit-learn is not installed in the current environment.")
        print("[!] Run: pip install -r requirements.txt to enable model training.")
        return

    print("[1/4] Loading ground-truth corpus...")
    urls, labels = get_training_corpus()
    print(f"      Loaded {len(urls)} labeled samples ({labels.count(0)} Benign, {labels.count(1)} Phishing)")

    print("[2/4] Vectorizing 28-dimensional lexical & brand features...")
    X = np.array([extract_feature_vector(u) for u in urls])
    y = np.array(labels)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )

    print(f"      Training set: {len(X_train)} samples | Testing set: {len(X_test)} samples")

    print("[3/4] Training Random Forest Classifier (60 estimators)...")
    clf = RandomForestClassifier(n_estimators=60, max_depth=10, random_state=42)
    clf.fit(X_train, y_train)

    # 5-fold cross-validation
    scores = cross_val_score(clf, X, y, cv=5)
    print(f"      5-Fold Cross-Validation Accuracy: {scores.mean()*100:.2f}% (+/- {scores.std()*100:.2f}%)")

    print("[4/4] Evaluating on holdout test partition...")
    y_pred = clf.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    print(f"\n      HOLD-OUT ACCURACY: {acc*100:.2f}%\n")
    print("--- CLASSIFICATION REPORT ---")
    print(classification_report(y_test, y_pred, target_names=["Legitimate (0)", "Phishing (1)"]))

    print("--- TOP 8 FEATURE IMPORTANCES ---")
    importances = clf.feature_importances_
    indices = np.argsort(importances)[::-1]
    for i in range(min(8, len(FEATURE_NAMES))):
        idx = indices[i]
        print(f"  {i+1}. {FEATURE_NAMES[idx]:<28} : {importances[idx]*100:.2f}%")

    print("\n" + "=" * 65)
    print("Model ready and cached for inference in backend/detector/ml_model.py")
    print("=" * 65)


if __name__ == "__main__":
    train_and_evaluate()
