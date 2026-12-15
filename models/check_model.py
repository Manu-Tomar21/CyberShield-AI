
import pandas as pd
from urllib.parse import urlparse
from sklearn.model_selection import GroupShuffleSplit


def main():
    print("\n========== DOMAIN-WISE VALIDATION CHECK ==========\n")

    # Dataset load karo
    df = pd.read_csv("dataset/phishing_dataset.csv")

    # Missing URL aur label records remove karo
    df = df.dropna(subset=["URL", "label"]).copy()

    # URL ko string format mein convert karo
    df["URL"] = df["URL"].astype(str).str.strip()

    # Empty URLs remove karo
    df = df[df["URL"] != ""].copy()

    # Har URL ka hostname extract karo
    def get_domain(url):
        try:
            return (urlparse(url).hostname or "").lower()
        except Exception:
            return ""

    df["Domain"] = df["URL"].apply(get_domain)

    # Empty domains remove karo
    df = df[df["Domain"] != ""].copy()

    print("Total dataset records:", len(df))
    print("Unique domains:", df["Domain"].nunique())

    # Domain-wise train/test split
    splitter = GroupShuffleSplit(
        n_splits=1,
        test_size=0.20,
        random_state=42
    )

    train_idx, test_idx = next(
        splitter.split(
            df,
            df["label"],
            groups=df["Domain"]
        )
    )

    train_data = df.iloc[train_idx]
    test_data = df.iloc[test_idx]

    # Training aur testing domains
    train_domains = set(train_data["Domain"])
    test_domains = set(test_data["Domain"])

    common_domains = train_domains.intersection(test_domains)

    print("\n========== SPLIT RESULTS ==========\n")

    print("Training records:", len(train_data))
    print("Testing records:", len(test_data))

    print("Training unique domains:", len(train_domains))
    print("Testing unique domains:", len(test_domains))

    print("Common domains:", len(common_domains))

    print("\nTraining label distribution:")
    print(train_data["label"].value_counts())

    print("\nTesting label distribution:")
    print(test_data["label"].value_counts())

    if len(common_domains) == 0:
        print("\nSUCCESS: No domain overlap between training and testing.")
    else:
        print("\nWARNING: Domain overlap detected.")

    print("\n========== CHECK COMPLETED ==========")


if __name__ == "__main__":
    main()
