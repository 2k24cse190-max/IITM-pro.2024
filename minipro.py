import pandas as pd

# Load dataset
df = pd.read_csv("data.csv")

avg_query_count = df["query_count"].mean()
avg_query_length = df["query_length"].mean()

print("Average Query Count:", avg_query_count)
print("Average Query Length:", avg_query_length)

print("\n--- Simple Threshold Detection ---")

for i, row in df.iterrows():
    if row["query_count"] > avg_query_count * 2 or row["query_length"] > avg_query_length * 2:
        print(f"User {row['user']} → Suspicious (Possible Evasion)")
    else:
        print(f"User {row['user']} → Normal")

# -------------------------------
# Z-SCORE DETECTION (FIXED)
# -------------------------------
df["z_score"] = (df["query_count"] - avg_query_count) / df["query_count"].std()

print("\n--- Z-Score Detection ---")

for i, row in df.iterrows():
    if abs(row["z_score"]) > 1.5:
        print(f"User {row['user']} → Suspicious (Z-score: {row['z_score']:.2f})")
    else:
        print(f"User {row['user']} → Normal (Z-score: {row['z_score']:.2f})")

# -------------------------------
# USER BEHAVIOR CHECK
# -------------------------------
print("\n--- User-Based Behavior Check ---")

users = df["user"].unique()

for user in users:
    user_data = df[df["user"] == user]

    user_avg_count = user_data["query_count"].mean()
    user_avg_length = user_data["query_length"].mean()

    print(f"\nUser {user} Average = Count: {user_avg_count}, Length: {user_avg_length}")

    for i, row in user_data.iterrows():
        if row["query_count"] > user_avg_count * 2 or row["query_length"] > user_avg_length * 2:
            print(f"User {user} → Behavior Change Detected")
        else:
            print(f"User {user} → Normal Behavior")

# -------------------------------
# QUERY LENGTH SPIKE
# -------------------------------
print("\n--- Query Length Spike Detection ---")

max_length = df["query_length"].max()
avg_length = df["query_length"].mean()

print("Max Query Length:", max_length)
print("Average Query Length:", avg_length)

for i, row in df.iterrows():
    if row["query_length"] > avg_length * 1.8:
        print(f"User {row['user']} → Long Query (Possible Data Extraction)")
    else:
        print(f"User {row['user']} → Normal Query Size")

# -------------------------------
# QUERY REPETITION
# -------------------------------
print("\n--- Query Repetition Detection ---")

user_counts = df["user"].value_counts()

for user, count in user_counts.items():
    print(f"User {user} executed {count} queries")

    if count > 4:
        print(f"User {user} → High Repetition (Possible Attack)")
    else:
        print(f"User {user} → Normal Activity")

# -------------------------------
# NEW FEATURE: TIME-BASED DETECTION
# -------------------------------
print("\n--- Time-Based Activity Detection ---")

if "time" in df.columns:
    for user in users:
        user_data = df[df["user"] == user].sort_values("time")

        time_diff = user_data["time"].diff().fillna(1)

        if (time_diff < 1).sum() > 2:
            print(f"User {user} → Rapid Requests (Bot/Attack Suspected)")
        else:
            print(f"User {user} → Normal Timing")
else:
    print("No 'time' column found. Skipping time-based detection.")

# -------------------------------
# NEW FEATURE: RISK SCORE SYSTEM
# -------------------------------
print("\n--- Final Risk Score ---")

df["risk_score"] = 0

for i, row in df.iterrows():
    score = 0

    if abs(row["z_score"]) > 1.5:
        score += 2

    if row["query_length"] > avg_query_length * 1.8:
        score += 2

    if row["query_count"] > avg_query_count * 2:
        score += 2

    df.at[i, "risk_score"] = score

# Final classification
for i, row in df.iterrows():
    if row["risk_score"] >= 4:
        print(f"User {row['user']} → HIGH RISK 🚨")
    elif row["risk_score"] >= 2:
        print(f"User {row['user']} → MEDIUM RISK ⚠️")
    else:
        print(f"User {row['user']} → LOW RISK ✅")