import glob
import os
import pandas as pd


def normalize_and_merge(
    raw_folder: str = "data/raw",
    output_path: str = "data/urls_dataset.csv",
    max_per_class: int = 10000,
):
    """
    Merges multiple downloaded phishing/benign CSV files into one clean, balanced
    dataset with exact columns: ['url', 'label'] (0 = Safe, 1 = Phishing).
    """
    os.makedirs(raw_folder, exist_ok=True)
    csv_files = glob.glob(os.path.join(raw_folder, "*.csv"))

    if not csv_files:
        print(f"[!] Place your downloaded CSV files inside '{raw_folder}/' first.")
        return

    all_dfs = []

    for file_path in csv_files:
        print(f"[*] Reading '{file_path}'...")
        try:
            df = pd.read_csv(file_path, low_memory=False)
        except Exception as e:
            print(f"[!] Skipped '{file_path}': {e}")
            continue

        # 1. Detect URL column (case-insensitive)
        url_col = next(
            (c for c in df.columns if c.strip().lower() in {"url", "urls", "domain", "link"}),
            None,
        )
        if not url_col:
            print(f"[!] No URL column found in '{file_path}'. Columns: {list(df.columns)}")
            continue

        # 2. Detect Label column (or infer from filename if single-class feed like phishtank.csv / tranco.csv)
        label_col = next(
            (c for c in df.columns if c.strip().lower() in {"label", "status", "type", "class", "phishing", "target"}),
            None,
        )

        temp = pd.DataFrame()
        temp["url"] = df[url_col].astype(str).str.strip()

        if label_col:
            raw_labels = df[label_col].astype(str).str.strip().str.lower()
            # Map common string/numeric labels to 1 (Phishing) and 0 (Safe)
            phish_values = {"1", "1.0", "phishing", "bad", "malicious", "yes", "true", "online"}
            safe_values = {"0", "0.0", "benign", "good", "legitimate", "safe", "no", "false"}

            def map_label(val):
                if val in phish_values:
                    return 1
                if val in safe_values:
                    return 0
                return None

            temp["label"] = raw_labels.map(map_label)
            temp = temp.dropna(subset=["label"])
            temp["label"] = temp["label"].astype(int)
        else:
            # Infer from filename if dataset has no label column (e.g. PhishTank feed vs Tranco top sites)
            fname = os.path.basename(file_path).lower()
            if any(k in fname for k in ["phish", "malicious", "bad", "urlhaus"]):
                temp["label"] = 1
            elif any(k in fname for k in ["benign", "safe", "good", "tranco", "majestic"]):
                temp["label"] = 0
            else:
                print(f"[!] Cannot determine label for '{file_path}'. Rename file with 'phish' or 'benign'.")
                continue

        all_dfs.append(temp[["url", "label"]])

    if not all_dfs:
        print("[!] No valid records extracted.")
        return

    merged = pd.concat(all_dfs, ignore_index=True)

    # Clean invalid/empty URLs and deduplicate
    merged = merged[merged["url"].str.len() > 5]
    merged = merged.drop_duplicates(subset=["url"]).reset_index(drop=True)

    # Balance classes so the model isn't biased toward whichever dataset was larger
    phish_df = merged[merged["label"] == 1]
    safe_df = merged[merged["label"] == 0]

    print(f"[*] Unique URLs found -> Safe: {len(safe_df)} | Phishing: {len(phish_df)}")

    sample_size = min(len(phish_df), len(safe_df), max_per_class)
    if sample_size == 0:
        print("[!] Need both Safe (0) and Phishing (1) URLs to balance the dataset.")
        return

    balanced = pd.concat([
        safe_df.sample(n=sample_size, random_state=42),
        phish_df.sample(n=sample_size, random_state=42),
    ]).sample(frac=1, random_state=42).reset_index(drop=True)

    balanced.to_csv(output_path, index=False)
    print(f"[+] Saved {len(balanced)} balanced URLs ({sample_size} Safe + {sample_size} Phishing) to '{output_path}'.")


if __name__ == "__main__":
    normalize_and_merge()
