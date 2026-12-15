
import os
import sys
import csv
import joblib
import numpy as np

from urllib.parse import urlparse

from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import Pipeline
from sklearn.impute import SimpleImputer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)


# ==========================================
# PROJECT PATH CONFIGURATION
# ==========================================

PROJECT_ROOT = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

sys.path.insert(0, PROJECT_ROOT)

from utils.url_features import (
    extract_url_features,
    FEATURE_COLUMNS
)


# ==========================================
# FILE PATHS
# ==========================================

DATASET_PATH = os.path.join(
    PROJECT_ROOT,
    "dataset",
    "phishing_dataset.csv"
)

MODEL_PATH = os.path.join(
    PROJECT_ROOT,
    "models",
    "phishing_model.pkl"
)


# ==========================================
# LOAD DATASET
# ==========================================

def load_dataset():

    print("\nLoading phishing dataset...")

    if not os.path.exists(DATASET_PATH):
        raise FileNotFoundError(
            f"Dataset not found: {DATASET_PATH}"
        )

    feature_data = []
    labels = []
    groups = []

    with open(
        DATASET_PATH,
        "r",
        encoding="utf-8-sig",
        newline=""
    ) as file:

        reader = csv.DictReader(file)

        if not reader.fieldnames:
            raise ValueError("Dataset CSV is empty.")

        column_lookup = {
            column.strip().lower(): column
            for column in reader.fieldnames
        }

        url_column = column_lookup.get("url")
        label_column = column_lookup.get("label")

        if url_column is None or label_column is None:
            raise ValueError(
                "CSV must contain URL and Label columns."
            )

        for row in reader:

            url = (row.get(url_column) or "").strip()
            label_value = (row.get(label_column) or "").strip()

            if not url or not label_value:
                continue

            try:
                label = int(float(label_value))
            except ValueError:
                continue

            if label not in [0, 1]:
                continue

            features = extract_url_features(url)

            feature_row = [
                features[column]
                for column in FEATURE_COLUMNS
            ]

            feature_data.append(feature_row)
            labels.append(label)

            parsed = urlparse(
                url if "://" in url else "//" + url
            )

            hostname = (parsed.hostname or "").lower()

            if not hostname:
                hostname = "unknown_" + str(len(groups))

            groups.append(hostname)

    if not feature_data:
        raise ValueError(
            "No valid URL records found in dataset."
        )

    X = np.asarray(feature_data, dtype=float)
    y = np.asarray(labels, dtype=int)
    groups = np.asarray(groups)

    print("Dataset loaded successfully!")
    print("Total records:", len(X))
    print("Total features:", len(FEATURE_COLUMNS))
    print("Phishing records:", int(np.sum(y == 0)))
    print("Legitimate records:", int(np.sum(y == 1)))

    return X, y, groups


# ==========================================
# DOMAIN-WISE TRAIN TEST SPLIT
# ==========================================

def split_dataset(X, y, groups):

    print("\nSplitting dataset by hostname...")

    splitter = GroupShuffleSplit(
        n_splits=1,
        test_size=0.20,
        random_state=42
    )

    train_indices, test_indices = next(
        splitter.split(X, y, groups)
    )

    X_train = X[train_indices]
    X_test = X[test_indices]

    y_train = y[train_indices]
    y_test = y[test_indices]

    train_groups = set(groups[train_indices])
    test_groups = set(groups[test_indices])

    common_domains = train_groups.intersection(
        test_groups
    )

    print("Training records:", len(X_train))
    print("Testing records:", len(X_test))
    print("Common hostnames:", len(common_domains))

    return X_train, X_test, y_train, y_test


# ==========================================
# RANDOM FOREST MODEL
# ==========================================

def create_model():

    print("\nCreating Random Forest model...")

    model = Pipeline([

        (
            "imputer",
            SimpleImputer(strategy="median")
        ),

        (
            "classifier",
            RandomForestClassifier(
                n_estimators=150,
                max_depth=20,
                min_samples_leaf=2,
                random_state=42,
                n_jobs=-1,
                class_weight="balanced"
            )
        )

    ])

    return model


# ==========================================
# MODEL TRAINING
# ==========================================

def train_model(model, X_train, y_train):

    print("\nTraining model...")

    model.fit(X_train, y_train)

    print("Model training completed!")

    return model


# ==========================================
# MODEL EVALUATION
# ==========================================

def evaluate_model(model, X_test, y_test):

    print("\nEvaluating model...")

    predictions = model.predict(X_test)

    accuracy = accuracy_score(
        y_test,
        predictions
    )

    print("\n================================")
    print("MODEL EVALUATION RESULTS")
    print("================================")

    print(
        f"\nAccuracy: {accuracy * 100:.2f}%"
    )

    print("\nClassification Report:")

    print(
        classification_report(
            y_test,
            predictions,
            labels=[0, 1],
            target_names=[
                "Phishing",
                "Legitimate"
            ],
            zero_division=0
        )
    )

    print("Confusion Matrix:")

    matrix = confusion_matrix(
        y_test,
        predictions,
        labels=[0, 1]
    )

    print(matrix)

    print("\nConfusion Matrix Meaning:")
    print("Top-left: Correct phishing predictions")
    print("Top-right: Phishing predicted as legitimate")
    print("Bottom-left: Legitimate predicted as phishing")
    print("Bottom-right: Correct legitimate predictions")

    return accuracy


# ==========================================
# SAVE TRAINED MODEL
# ==========================================

def save_model(model):

    print("\nSaving trained model...")

    model_bundle = {

        "model": model,

        "feature_columns": FEATURE_COLUMNS,

        "label_mapping": {
            0: "Phishing",
            1: "Legitimate"
        }

    }

    joblib.dump(
        model_bundle,
        MODEL_PATH
    )

    print("Model saved successfully!")
    print("Saved location:", MODEL_PATH)


# ==========================================
# MAIN FUNCTION
# ==========================================

def main():

    print("\n================================")
    print("CYBERSHIELD AI")
    print("PHISHING DETECTION MODEL TRAINING")
    print("================================")

    try:

        X, y, groups = load_dataset()

        X_train, X_test, y_train, y_test = (
            split_dataset(X, y, groups)
        )

        model = create_model()

        model = train_model(
            model,
            X_train,
            y_train
        )

        evaluate_model(
            model,
            X_test,
            y_test
        )

        save_model(model)

        print("\n================================")
        print("TRAINING PROCESS COMPLETED")
        print("================================")

    except Exception as error:

        print("\nERROR:", error)
        raise


if __name__ == "__main__":
    main()
