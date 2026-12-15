
import os
import sys
import csv
import joblib
import numpy as np

from urllib.parse import urlparse

from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

# Project root path add karna
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

from utils.url_features import extract_url_features

DATASET_PATH = os.path.join(
    BASE_DIR, "dataset", "phishing_dataset.csv"
)

MODEL_PATH = os.path.join(
    BASE_DIR, "models", "phishing_model.pkl"
)

if not os.path.exists(DATASET_PATH):
    print("Dataset file nahi mili!")
    raise SystemExit

if not os.path.exists(MODEL_PATH):
    print("Trained model nahi mila!")
    raise SystemExit

# Model load
bundle = joblib.load(MODEL_PATH)

model = bundle["model"]
feature_columns = bundle["feature_columns"]

X = []
y = []

# Dataset read
with open(DATASET_PATH, "r", encoding="utf-8-sig", newline="") as file:
    reader = csv.DictReader(file)

    for row in reader:
        url = row.get("URL", "").strip()
        label = row.get("label", "").strip()

        if not url or label not in ("0", "1"):
            continue

        features = extract_url_features(url)

        X.append([
            features[column]
            for column in feature_columns
        ])

        y.append(int(label))

X = np.array(X)
y = np.array(y)

# Prediction
predictions = model.predict(X)

# Evaluation
accuracy = accuracy_score(y, predictions)

print("\n===== MODEL EVALUATION REPORT =====")
print("\nTotal URLs:", len(y))
print("Features Used:", len(feature_columns))
print("\nAccuracy:", round(accuracy * 100, 2), "%")

print("\nClassification Report:")
print(classification_report(
    y,
    predictions,
    target_names=["Phishing", "Legitimate"],
    zero_division=0
))

print("\nConfusion Matrix:")
print(confusion_matrix(y, predictions))

print("\nEvaluation Complete!")
