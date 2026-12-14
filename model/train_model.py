import os
import sys
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import train_test_split

# Allow importing feature_extractor when running from project root
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from feature_extractor import extract_url_features

FEATURE_COLUMNS = [
    "url_length",
    "dot_count",
    "hyphen_count",
    "has_at_symbol",
    "uses_ip",
    "is_https",
    "keyword_count",
    "redirect_count",
    "brand_similarity",
    "is_newly_registered",
]


def train_pipeline(
    dataset_path: str = "data/urls_dataset.csv",
    model_output_path: str = "model/phishing_rf_model.joblib",
):
    if not os.path.exists(dataset_path):
        raise FileNotFoundError(
            f"Dataset not found at '{dataset_path}'. Run data/create-sample-data.py first."
        )

    print(f"[*] Loading dataset from '{dataset_path}'...")
    df = pd.read_csv(dataset_path)

    print("[*] Extracting static lexical & brand-impersonation features (offline mode)...")
    feature_rows = []
    for url in df["url"]:
        result = extract_url_features(str(url), enable_live_osint=False)
        feature_rows.append(result["features"])

    X = pd.DataFrame(feature_rows)[FEATURE_COLUMNS]
    y = df["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    print("[*] Training lightweight Random Forest Classifier...")
    clf = RandomForestClassifier(
        n_estimators=100,
        max_depth=10,
        random_state=42,
        n_jobs=-1,
    )
    clf.fit(X_train, y_train)

    # Evaluate on held-out test set
    y_pred = clf.predict(X_test)
    acc = accuracy_score(y_test, y_pred)

    print(f"\n[+] Model Accuracy on Test Split: {acc * 100:.2f}%")
    print("\n--- Classification Report ---")
    print(classification_report(y_test, y_pred, target_names=["Safe (0)", "Phishing (1)"]))
    print("--- Confusion Matrix ---")
    print(confusion_matrix(y_test, y_pred))

    # Save model bundle (classifier + ordered feature names)
    os.makedirs(os.path.dirname(model_output_path), exist_ok=True)
    artifact = {
        "model": clf,
        "feature_columns": FEATURE_COLUMNS,
    }
    joblib.dump(artifact, model_output_path)
    print(f"\n[+] Saved trained model artifact to '{model_output_path}'.")


if __name__ == "__main__":
    train_pipeline()
