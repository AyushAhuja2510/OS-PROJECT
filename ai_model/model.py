"""
model.py — AI Anomaly Detection Model for System Call Analysis

Uses scikit-learn's Isolation Forest to detect anomalous process behavior
based on system call frequency patterns.

The model converts raw logs into per-process feature vectors and
identifies processes with unusual syscall distributions.
"""

import numpy as np
import joblib
import os
from collections import Counter, defaultdict
from typing import List, Dict, Tuple, Optional


class SyscallAnomalyDetector:
    """
    Anomaly detection model for system call log analysis.
    
    Converts raw syscall logs into per-process feature vectors,
    trains an Isolation Forest model on normal behavior, and
    predicts whether new process patterns are anomalous.
    
    Features extracted per process:
        - open_count: Number of 'open' syscalls
        - read_count: Number of 'read' syscalls
        - write_count: Number of 'write' syscalls
        - execve_count: Number of 'execve' syscalls
        - total_calls: Total number of system calls
        - open_ratio: Fraction of calls that are 'open'
        - read_ratio: Fraction of calls that are 'read'
        - write_ratio: Fraction of calls that are 'write'
        - execve_ratio: Fraction of calls that are 'execve'
        - diversity: Number of distinct syscall types used
        - call_rate: Calls per second (if timestamps available)
    """

    # System calls we track
    SYSCALLS = ["open", "read", "write", "execve"]

    # Feature names (for interpretability)
    FEATURE_NAMES = [
        "open_count", "read_count", "write_count", "execve_count",
        "total_calls",
        "open_ratio", "read_ratio", "write_ratio", "execve_ratio",
        "diversity", "call_rate",
    ]

    def __init__(self, contamination: float = 0.1, random_state: int = 42):
        """
        Args:
            contamination: Expected proportion of anomalies (0 to 0.5).
                          Higher = more sensitive (more false positives).
            random_state: Random seed for reproducibility.
        """
        self.contamination = contamination
        self.random_state = random_state
        self.model = None
        self._is_trained = False

    def _logs_to_process_groups(self, logs: List[Dict]) -> Dict[str, List[Dict]]:
        """
        Group log entries by (pid, process_name).
        
        Args:
            logs: List of log entry dicts with keys:
                  timestamp, pid, process_name, syscall_name
        
        Returns:
            Dict mapping "pid:process_name" to list of entries.
        """
        groups = defaultdict(list)
        for entry in logs:
            key = f"{entry['pid']}:{entry['process_name']}"
            groups[key].append(entry)
        return dict(groups)

    def _extract_features(self, entries: List[Dict]) -> np.ndarray:
        """
        Extract feature vector from a list of log entries for one process.
        
        Args:
            entries: List of log entries for a single process.
        
        Returns:
            1D numpy array of features.
        """
        # Count each syscall type
        syscall_counts = Counter(e["syscall_name"] for e in entries)

        open_count = syscall_counts.get("open", 0)
        read_count = syscall_counts.get("read", 0)
        write_count = syscall_counts.get("write", 0)
        execve_count = syscall_counts.get("execve", 0)
        total = len(entries)

        # Ratios (avoid division by zero)
        if total > 0:
            open_ratio = open_count / total
            read_ratio = read_count / total
            write_ratio = write_count / total
            execve_ratio = execve_count / total
        else:
            open_ratio = read_ratio = write_ratio = execve_ratio = 0.0

        # Diversity: number of distinct syscall types used
        diversity = len(syscall_counts)

        # Call rate: calls per second
        timestamps = sorted(e["timestamp"] for e in entries)
        if len(timestamps) >= 2:
            time_span = timestamps[-1] - timestamps[0]
            call_rate = total / time_span if time_span > 0 else total
        else:
            call_rate = total  # Single entry

        return np.array([
            open_count, read_count, write_count, execve_count,
            total,
            open_ratio, read_ratio, write_ratio, execve_ratio,
            diversity, call_rate,
        ], dtype=np.float64)

    def _prepare_features(self, logs: List[Dict]) -> Tuple[np.ndarray, List[Dict]]:
        """
        Convert raw logs into a feature matrix (one row per process).
        
        Args:
            logs: All log entries.
        
        Returns:
            Tuple of (feature_matrix, process_info_list).
            process_info_list contains dicts with pid, process_name, entry_count.
        """
        groups = self._logs_to_process_groups(logs)

        features_list = []
        process_info = []

        for key, entries in groups.items():
            pid_str, proc_name = key.split(":", 1)

            feature_vec = self._extract_features(entries)
            features_list.append(feature_vec)

            process_info.append({
                "pid": int(pid_str),
                "process_name": proc_name,
                "entry_count": len(entries),
            })

        if not features_list:
            return np.array([]).reshape(0, len(self.FEATURE_NAMES)), []

        return np.vstack(features_list), process_info

    def train(self, logs: List[Dict]) -> Dict:
        """
        Train the Isolation Forest model on log data.
        
        The model learns what "normal" syscall patterns look like.
        Future predictions will flag processes that deviate from
        these patterns.
        
        Args:
            logs: List of log entry dicts (training data).
        
        Returns:
            Dict with training summary (num_processes, num_features, etc.)
        """
        from sklearn.ensemble import IsolationForest

        X, process_info = self._prepare_features(logs)

        if len(X) == 0:
            raise ValueError("No data to train on. Provide logs with entries.")

        # Create and fit the Isolation Forest model
        self.model = IsolationForest(
            contamination=self.contamination,
            random_state=self.random_state,
            n_estimators=100,   # Number of trees
            max_samples="auto",
            bootstrap=False,
        )

        self.model.fit(X)
        self._is_trained = True

        # Training summary
        predictions = self.model.predict(X)
        scores = self.model.decision_function(X)
        n_anomalies = int(np.sum(predictions == -1))

        return {
            "status": "trained",
            "num_processes": len(X),
            "num_features": X.shape[1],
            "feature_names": self.FEATURE_NAMES,
            "anomalies_in_training": n_anomalies,
            "contamination": self.contamination,
        }

    def predict(self, logs: List[Dict]) -> List[Dict]:
        """
        Predict anomalies in the given log data.
        
        Args:
            logs: List of log entry dicts to analyze.
        
        Returns:
            List of prediction dicts, one per process:
            {
                "pid": int,
                "process_name": str,
                "entry_count": int,
                "anomaly_score": float,  (-1 to 0 = more anomalous)
                "is_anomaly": bool,
                "prediction": int,  (1 = normal, -1 = anomaly)
                "risk_level": str,  ("low", "medium", "high")
            }
        """
        if not self._is_trained or self.model is None:
            raise RuntimeError("Model is not trained. Call train() first.")

        X, process_info = self._prepare_features(logs)

        if len(X) == 0:
            return []

        # Get predictions and anomaly scores
        predictions = self.model.predict(X)
        scores = self.model.decision_function(X)

        results = []
        for i, info in enumerate(process_info):
            score = float(scores[i])
            pred = int(predictions[i])
            is_anomaly = pred == -1

            # Determine risk level based on score
            if score > 0:
                risk_level = "low"
            elif score > -0.2:
                risk_level = "medium"
            else:
                risk_level = "high"

            results.append({
                "pid": info["pid"],
                "process_name": info["process_name"],
                "entry_count": info["entry_count"],
                "anomaly_score": round(score, 4),
                "is_anomaly": is_anomaly,
                "prediction": pred,
                "risk_level": risk_level,
            })

        # Sort by anomaly score (most anomalous first)
        results.sort(key=lambda x: x["anomaly_score"])

        return results

    def save(self, filepath: str):
        """
        Save the trained model to disk using joblib.
        
        Args:
            filepath: Path to save the model file (.pkl).
        """
        if not self._is_trained:
            raise RuntimeError("Cannot save untrained model.")

        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        joblib.dump({
            "model": self.model,
            "contamination": self.contamination,
            "random_state": self.random_state,
            "feature_names": self.FEATURE_NAMES,
        }, filepath)
        print(f"[Model] Saved to {filepath}")

    def load(self, filepath: str):
        """
        Load a previously trained model from disk.
        
        Args:
            filepath: Path to the model file (.pkl).
        """
        if not os.path.exists(filepath):
            raise FileNotFoundError(f"Model file not found: {filepath}")

        data = joblib.load(filepath)
        self.model = data["model"]
        self.contamination = data["contamination"]
        self.random_state = data["random_state"]
        self._is_trained = True
        print(f"[Model] Loaded from {filepath}")
