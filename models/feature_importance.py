
import os
import joblib

# Project folder ka path
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

MODEL_PATH = os.path.join(
    BASE_DIR, "models", "phishing_model.pkl"
)

# Trained model load karo
if not os.path.exists(MODEL_PATH):
    print("Model file nahi mili!")
    raise SystemExit

bundle = joblib.load(MODEL_PATH)

model = bundle["model"]
feature_columns = bundle["feature_columns"]

# Random Forest classifier se importance nikalo
classifier = model.named_steps["classifier"]
importance_values = classifier.feature_importances_

# Features ko importance ke according sort karo
results = sorted(
    zip(feature_columns, importance_values),
    key=lambda item: item[1],
    reverse=True
)

print("\n===== FEATURE IMPORTANCE REPORT =====\n")

for feature, importance in results:
    print(f"{feature:30} : {importance:.4f}")

print("\nAnalysis Complete!")
