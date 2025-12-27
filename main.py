import pandas as pd
from rule_engine import generate_ml_features

# Load dataset
df = pd.read_csv(r"C:\Projects\Rule Engine\data\Normalized_Security_Logs.csv")

# Generate features for each log
feature_rows = []
for _, row in df.iterrows():
    feature_rows.append(generate_ml_features(row.to_dict()))

# Create feature DataFrame
features_df = pd.DataFrame(feature_rows)

# Combine original logs + features (optional but recommended)
final_df = pd.concat([df, features_df], axis=1)

# Save output
final_df.to_csv("data/Final_Featured_Logs.csv", index=False)

print("Feature extraction completed.")
print("Output saved as data/Final_Featured_Logs.csv")
