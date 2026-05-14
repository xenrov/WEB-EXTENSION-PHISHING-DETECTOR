import pandas as pd
import sys
import io

# Fix Windows terminal encoding
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')

# --- CONFIGURATION ---
DATASET_FILE = 'Dataset.csv'               # Balanced dataset (100K safe + 16.6K phishing)
MALAYSIAN_FILE = 'malaysian_dataset.csv'   # Our small Malaysian dataset
PHISHTANK_FILE = 'phishtank_dataset.csv'   # PhishTank phishing URLs
OUTPUT_FILE = 'final_dataset.csv'          # The combined, balanced output

print("=" * 50)
print("   SMART FILTER - Dataset Builder")
print("=" * 50)

try:
    # =============================================
    # STEP 1: Load the main dataset (Dataset.csv)
    # =============================================
    print("\n📂 STEP 1: Loading main dataset...")
    df = pd.read_csv(DATASET_FILE, usecols=['url', 'label'])
    print(f"   Loaded {len(df):,} total rows from Dataset.csv")

    # Separate into phishing and safe
    df_phish = df[df['label'] == 1]
    df_safe = df[df['label'] == 0]
    print(f"   - Safe URLs:     {len(df_safe):,}")
    print(f"   - Phishing URLs: {len(df_phish):,}")

    # =============================================
    # STEP 2: Load Malaysian dataset
    # =============================================
    print("\n📂 STEP 2: Loading Malaysian data...")
    try:
        df_my = pd.read_csv(MALAYSIAN_FILE)
        df_my = df_my.dropna()
        df_my = df_my[df_my['url'].astype(str).str.strip() != ""]
        print(f"   Loaded {len(df_my):,} Malaysian URLs.")
    except FileNotFoundError:
        print("   ⚠️ Malaysian dataset not found. Continuing without it.")
        df_my = pd.DataFrame(columns=['url', 'label'])

    # =============================================
    # STEP 3: Load PhishTank dataset
    # =============================================
    print("\n📂 STEP 3: Loading PhishTank data...")
    try:
        df_pt = pd.read_csv(PHISHTANK_FILE)
        # Normalize column names (PhishTank uses 'URL','Label' instead of 'url','label')
        df_pt.columns = df_pt.columns.str.lower()
        df_pt = df_pt.dropna(subset=['url', 'label'])
        df_pt = df_pt[df_pt['url'].astype(str).str.strip() != ""]
        print(f"   Loaded {len(df_pt):,} PhishTank URLs (all phishing).")
    except FileNotFoundError:
        print("   ⚠️ PhishTank dataset not found. Continuing without it.")
        df_pt = pd.DataFrame(columns=['url', 'label'])

    # =============================================
    # STEP 4: Combine and balance
    # =============================================
    print("\n⚖️ STEP 4: Combining & balancing dataset...")

    # Collect all safe URLs
    all_safe = pd.concat([
        df_safe,
        df_my[df_my['label'] == 0]
    ], ignore_index=True).drop_duplicates(subset=['url'])

    # Collect all phishing URLs
    all_phish = pd.concat([
        df_phish,
        df_my[df_my['label'] == 1],
        df_pt[['url', 'label']]
    ], ignore_index=True).drop_duplicates(subset=['url'])

    print(f"   Total safe URLs available:     {len(all_safe):,}")
    print(f"   Total phishing URLs available: {len(all_phish):,}")

    # Downsample phishing to match safe count for a balanced dataset
    if len(all_phish) > len(all_safe):
        all_phish_balanced = all_phish.sample(n=len(all_safe), random_state=42)
        print(f"   Downsampled phishing to {len(all_phish_balanced):,} to match safe count")
    else:
        all_phish_balanced = all_phish
        print(f"   Using all {len(all_phish_balanced):,} phishing URLs")

    # =============================================
    # STEP 5: Build final dataset
    # =============================================
    print("\n🔗 STEP 5: Building final dataset...")

    df_final = pd.concat([all_safe, all_phish_balanced], ignore_index=True)

    # Shuffle the rows randomly
    df_final = df_final.sample(frac=1, random_state=42).reset_index(drop=True)

    # Remove any remaining duplicates
    before_dedup = len(df_final)
    df_final = df_final.drop_duplicates(subset=['url'])
    after_dedup = len(df_final)
    if before_dedup != after_dedup:
        print(f"   Removed {before_dedup - after_dedup} duplicate URLs.")

    # =============================================
    # STEP 6: Save the final dataset
    # =============================================
    print("\n💾 STEP 6: Saving...")
    df_final.to_csv(OUTPUT_FILE, index=False)

    final_phish = len(df_final[df_final['label'] == 1])
    final_safe = len(df_final[df_final['label'] == 0])

    print(f"\n{'=' * 50}")
    print(f"   ✅ DONE! Created '{OUTPUT_FILE}'")
    print(f"   📊 Total rows:    {len(df_final):,}")
    print(f"      - Safe:        {final_safe:,}")
    print(f"      - Phishing:    {final_phish:,}")
    print(f"      - Balance:     {final_phish/(final_phish+final_safe)*100:.1f}% phishing / {final_safe/(final_phish+final_safe)*100:.1f}% safe")
    print(f"{'=' * 50}")
    print(f"\n   Next step: Run 'python train_model.py' to retrain the AI!")

except Exception as e:
    print(f"\n   Error: {e}")
    print("   Make sure 'Dataset.csv' exists and has 'url' and 'label' columns.")