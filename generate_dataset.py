import pandas as pd
import numpy as np
import random
from datetime import datetime, timedelta

np.random.seed(99)
random.seed(99)

PROTOCOLS = ["IEC104", "IEC61850", "Modbus", "DNP3"]
FLAGS = ["SYN", "ACK", "PSH", "FIN", "RST", "URG"]
ICS_PORTS = [2404, 102, 502, 20000]
ATTACK_TYPES = ["DoS", "Replay", "FalseDataInjection", "UnauthorizedAccess", "ScanProbe"]

n_normal = 3500
n_anomaly = 500
base_time = datetime(2025, 1, 1, 0, 0, 0)

records = []

# ── NORMAL TRAFFIC ──────────────────────────────────────────────────────────
for i in range(n_normal):
    protocol = random.choice(PROTOCOLS)
    records.append({
        "timestamp": (base_time + timedelta(seconds=i * 2)).strftime("%Y-%m-%d %H:%M:%S"),
        "src_ip": f"192.168.{random.randint(1,3)}.{random.randint(1,50)}",
        "dst_ip": f"192.168.{random.randint(1,3)}.{random.randint(51,100)}",
        "protocol": protocol,
        # Packet length: 60–600 bytes, overlaps with some attacks
        "packet_length": int(np.clip(np.random.normal(180, 60), 60, 600)),
        # Fast but with some variability
        "inter_arrival_time": round(np.clip(np.random.exponential(0.4) + 0.05, 0.01, 5.0), 4),
        # Entropy: typical protocol data 2.5–5.5 (overlaps with mild attacks)
        "payload_entropy": round(np.clip(np.random.normal(4.0, 0.7), 1.5, 7.5), 4),
        "port": random.choice(ICS_PORTS),
        "flag": random.choice(["SYN", "ACK", "PSH", "FIN"]),
        "num_connections": int(np.clip(np.random.normal(6, 2), 1, 20)),
        "error_rate": round(np.clip(np.random.normal(0.015, 0.02), 0.0, 0.12), 4),
        "cpu_usage": round(np.clip(np.random.normal(38, 12), 5, 75), 2),
        "memory_usage": round(np.clip(np.random.normal(52, 13), 15, 80), 2),
        "label": "normal",
        "is_anomaly": 0
    })

# ── ANOMALY TRAFFIC ─────────────────────────────────────────────────────────
for i in range(n_anomaly):
    attack = random.choice(ATTACK_TYPES)
    noise = np.random.normal(0, 1)  # global noise per sample

    if attack == "DoS":
        # Flood: many small packets, very fast, high connections
        pkt_len = int(np.clip(np.random.normal(120, 40), 60, 350))   # overlaps normal
        iat = round(np.clip(np.random.exponential(0.03), 0.005, 0.3), 4)
        entropy = round(np.clip(np.random.normal(3.8, 0.6), 2.0, 6.0), 4)
        conns = int(np.clip(np.random.normal(80, 20), 30, 150))
        err = round(np.clip(np.random.normal(0.35, 0.15), 0.05, 0.85), 4)
        cpu = round(np.clip(np.random.normal(88, 8), 60, 100), 2)
        mem = round(np.clip(np.random.normal(82, 8), 55, 100), 2)

    elif attack == "Replay":
        # Exact packet copies, normal-looking but repeated
        pkt_len = int(np.clip(np.random.normal(175, 55), 80, 500))   # very similar to normal
        iat = round(np.clip(np.random.normal(0.38, 0.12), 0.05, 2.0), 4)
        entropy = round(np.clip(np.random.normal(3.9, 0.5), 2.5, 5.5), 4)
        conns = int(np.clip(np.random.normal(12, 4), 3, 30))
        err = round(np.clip(np.random.normal(0.08, 0.06), 0.01, 0.35), 4)
        cpu = round(np.clip(np.random.normal(55, 15), 30, 85), 2)
        mem = round(np.clip(np.random.normal(63, 14), 30, 88), 2)

    elif attack == "FalseDataInjection":
        # Modified payloads — higher entropy, slightly longer packets
        pkt_len = int(np.clip(np.random.normal(280, 80), 100, 600))
        iat = round(np.clip(np.random.normal(0.45, 0.2), 0.05, 3.0), 4)
        entropy = round(np.clip(np.random.normal(6.2, 0.6), 4.0, 7.5), 4)
        conns = int(np.clip(np.random.normal(8, 3), 2, 20))
        err = round(np.clip(np.random.normal(0.12, 0.07), 0.01, 0.45), 4)
        cpu = round(np.clip(np.random.normal(48, 12), 20, 78), 2)
        mem = round(np.clip(np.random.normal(60, 12), 25, 82), 2)

    elif attack == "UnauthorizedAccess":
        # Probing from unusual IPs, normal packet sizes
        pkt_len = int(np.clip(np.random.normal(200, 70), 60, 480))
        iat = round(np.clip(np.random.normal(0.55, 0.3), 0.05, 4.0), 4)
        entropy = round(np.clip(np.random.normal(4.5, 0.9), 2.0, 7.0), 4)
        conns = int(np.clip(np.random.normal(18, 6), 5, 45))
        err = round(np.clip(np.random.normal(0.18, 0.10), 0.02, 0.55), 4)
        cpu = round(np.clip(np.random.normal(45, 13), 20, 80), 2)
        mem = round(np.clip(np.random.normal(58, 14), 25, 85), 2)

    else:  # ScanProbe
        # Port scanning: many connections, low payload, rapid succession
        pkt_len = int(np.clip(np.random.normal(90, 30), 40, 250))
        iat = round(np.clip(np.random.exponential(0.08), 0.005, 0.5), 4)
        entropy = round(np.clip(np.random.normal(2.8, 0.7), 1.0, 5.0), 4)
        conns = int(np.clip(np.random.normal(40, 12), 15, 90))
        err = round(np.clip(np.random.normal(0.25, 0.12), 0.05, 0.70), 4)
        cpu = round(np.clip(np.random.normal(62, 14), 30, 90), 2)
        mem = round(np.clip(np.random.normal(65, 12), 35, 88), 2)

    records.append({
        "timestamp": (base_time + timedelta(seconds=(n_normal + i) * 2)).strftime("%Y-%m-%d %H:%M:%S"),
        "src_ip": f"10.{random.randint(0,5)}.{random.randint(0,10)}.{random.randint(1,254)}",
        "dst_ip": f"192.168.{random.randint(1,3)}.{random.randint(1,100)}",
        "protocol": random.choice(PROTOCOLS),
        "packet_length": pkt_len,
        "inter_arrival_time": iat,
        "payload_entropy": entropy,
        "port": random.choice(ICS_PORTS + [8080, 22, 23, 443]),
        "flag": random.choice(FLAGS),
        "num_connections": conns,
        "error_rate": err,
        "cpu_usage": cpu,
        "memory_usage": mem,
        "label": attack,
        "is_anomaly": 1
    })

# Shuffle so normal and anomaly are mixed
random.shuffle(records)
df = pd.DataFrame(records)
df.to_csv("ics_smartgrid_dataset.csv", index=False)
print(df.shape)
print(df["label"].value_counts())
print("\nFeature overlap check (normal vs anomaly means):")
for col in ["packet_length","inter_arrival_time","payload_entropy","num_connections","error_rate","cpu_usage"]:
    n_mean = df[df["is_anomaly"]==0][col].mean()
    a_mean = df[df["is_anomaly"]==1][col].mean()
    print(f"  {col}: normal={n_mean:.3f}  anomaly={a_mean:.3f}")
