"""
train.py — Train the Syscall Anomaly Detection Model

Reads sample data, trains the Isolation Forest model,
and saves it to disk for use by the backend.

Usage:
    python ai_model/train.py
"""

import os
import sys
import csv
import io

# Force UTF-8 output on Windows to handle special characters
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')

# Add project root to path so we can import the model module
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, project_root)

from ai_model.model import SyscallAnomalyDetector


def load_logs_from_csv(filepath: str) -> list:
    """
    Load log entries from a CSV file.
    
    Args:
        filepath: Path to the CSV file.
    
    Returns:
        List of log entry dictionaries.
    """
    logs = []
    with open(filepath, "r", newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            try:
                logs.append({
                    "timestamp": float(row["timestamp"]),
                    "pid": int(row["pid"]),
                    "process_name": row["process_name"].strip(),
                    "syscall_name": row["syscall_name"].strip(),
                })
            except (ValueError, KeyError):
                continue  # Skip malformed rows
    return logs


def main():
    """Train the model and save it."""
    print("=" * 60)
    print("  AI Syscall Anomaly Detector -- Training Script")
    print("=" * 60)

    # -- Load sample data --
    sample_data_path = os.path.join(project_root, "sample_data", "syscall_logs.csv")

    if not os.path.exists(sample_data_path):
        print(f"\n[ERROR] Sample data not found at: {sample_data_path}")
        print("   Run the simulator first or provide sample data.")
        sys.exit(1)

    print(f"\n[LOAD] Loading data from: {sample_data_path}")
    logs = load_logs_from_csv(sample_data_path)
    print(f"   Loaded {len(logs)} log entries")

    if len(logs) == 0:
        print("\n[ERROR] No valid log entries found. Check the CSV file format.")
        sys.exit(1)

    # -- Show data summary --
    processes = set(f"{l['pid']}:{l['process_name']}" for l in logs)
    syscalls = set(l["syscall_name"] for l in logs)
    print(f"   Unique processes: {len(processes)}")
    print(f"   Unique syscalls: {syscalls}")

    # -- Create and train model --
    print("\n[TRAIN] Training Isolation Forest model...")

    detector = SyscallAnomalyDetector(
        contamination=0.15,  # Expect ~15% anomalous processes
        random_state=42,
    )

    summary = detector.train(logs)

    print(f"\n[OK] Training complete!")
    print(f"   Processes analyzed: {summary['num_processes']}")
    print(f"   Features per process: {summary['num_features']}")
    print(f"   Anomalies detected in training data: "
          f"{summary['anomalies_in_training']}")

    # -- Run prediction on training data to show results --
    print("\n[PREDICT] Running predictions on training data...")
    results = detector.predict(logs)

    print(f"\n{'Process':<20} {'PID':<8} {'Calls':<8} {'Score':<10} "
          f"{'Status':<12} {'Risk':<8}")
    print("-" * 72)

    for r in results:
        status = "!! ANOMALY" if r["is_anomaly"] else "   Normal"
        print(f"{r['process_name']:<20} {r['pid']:<8} {r['entry_count']:<8} "
              f"{r['anomaly_score']:<10.4f} {status:<12} {r['risk_level']:<8}")

    # -- Save model --
    model_path = os.path.join(project_root, "ai_model", "trained_model.pkl")
    print(f"\n[SAVE] Saving model to: {model_path}")
    detector.save(model_path)

    print("\n" + "=" * 60)
    print("  Training complete! Model saved successfully.")
    print("=" * 60)

    # -- Show anomalies summary --
    anomalies = [r for r in results if r["is_anomaly"]]
    if anomalies:
        print(f"\n[ALERT] Detected {len(anomalies)} anomalous process(es):")
        for a in anomalies:
            print(f"   - {a['process_name']} (PID {a['pid']}) -- "
                  f"risk: {a['risk_level']}, score: {a['anomaly_score']:.4f}")
    else:
        print("\n[OK] No anomalies detected in training data.")


if __name__ == "__main__":
    main()
