
import os
import sys
import joblib

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

from utils.url_features import extract_url_features

MODEL_PATH = os.path.join(
    BASE_DIR, "models", "phishing_model.pkl"
)

bundle = joblib.load(MODEL_PATH)

model = bundle["model"]
feature_columns = bundle["feature_columns"]

# Sirf trusted, manually selected test URLs
test_urls = [
    "https://www.python.org",
    "https://www.wikipedia.org",
    "https://www.mozilla.org",
    "https://www.debian.org",
    "https://www.nist.gov"
]

print("\n===== INDEPENDENT URL TESTING =====\n")

for url in test_urls:
    features = extract_url_features(url)

    input_data = [[
        features[column]
        for column in feature_columns
    ]]

    prediction = model.predict(input_data)[0]
    probabilities = model.predict_proba(input_data)[0]

    classes = list(model.classes_)
    phishing_index = classes.index(0)

    phishing_probability = probabilities[phishing_index] * 100

    result = "Phishing" if prediction == 0 else "Legitimate"

    print("URL:", url)
    print("Prediction:", result)
    print("Phishing Probability:", round(phishing_probability, 2), "%")
    print("-" * 60)

print("\nTesting Complete!")
