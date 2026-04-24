"""
simulator.py — System Call Log Simulator

Generates realistic fake system call logs for development and testing.
Simulates both normal processes and occasional suspicious activity.

This allows the full pipeline (backend → AI → frontend) to work
without a real Linux kernel module loaded.
"""

import csv
import os
import random
import time
import threading
from typing import Optional


# ─────────────────────────────────────────────
# Normal process profiles
# Each profile defines: process name, PID range, syscall weights
# ─────────────────────────────────────────────

NORMAL_PROFILES = [
    {
        "name": "bash",
        "pid_range": (1001, 1005),
        "syscalls": {"open": 0.25, "read": 0.35, "write": 0.30, "execve": 0.10},
    },
    {
        "name": "python3",
        "pid_range": (1010, 1015),
        "syscalls": {"open": 0.20, "read": 0.35, "write": 0.30, "execve": 0.15},
    },
    {
        "name": "nginx",
        "pid_range": (1020, 1025),
        "syscalls": {"open": 0.15, "read": 0.40, "write": 0.40, "execve": 0.05},
    },
    {
        "name": "sshd",
        "pid_range": (1030, 1035),
        "syscalls": {"open": 0.20, "read": 0.35, "write": 0.35, "execve": 0.10},
    },
    {
        "name": "cron",
        "pid_range": (1040, 1045),
        "syscalls": {"open": 0.20, "read": 0.25, "write": 0.15, "execve": 0.40},
    },
    {
        "name": "systemd",
        "pid_range": (1050, 1055),
        "syscalls": {"open": 0.25, "read": 0.30, "write": 0.25, "execve": 0.20},
    },
    {
        "name": "node",
        "pid_range": (1060, 1065),
        "syscalls": {"open": 0.20, "read": 0.35, "write": 0.35, "execve": 0.10},
    },
    {
        "name": "postgres",
        "pid_range": (1070, 1075),
        "syscalls": {"open": 0.20, "read": 0.40, "write": 0.35, "execve": 0.05},
    },
]

# ─────────────────────────────────────────────
# Suspicious process profiles (injected occasionally)
# These have unusual syscall patterns that the AI should detect
# ─────────────────────────────────────────────

SUSPICIOUS_PROFILES = [
    {
        "name": "xmrig_miner",
        "pid_range": (9990, 9995),
        # Cryptominer: heavy read/write, very little open/exec
        "syscalls": {"open": 0.05, "read": 0.45, "write": 0.48, "execve": 0.02},
    },
    {
        "name": "rootkit_loader",
        "pid_range": (9980, 9985),
        # Rootkit: heavy on execve and write, minimal read
        "syscalls": {"open": 0.15, "read": 0.05, "write": 0.35, "execve": 0.45},
    },
    {
        "name": "rev_shell",
        "pid_range": (9970, 9975),
        # Reverse shell: heavy execve, lots of write
        "syscalls": {"open": 0.10, "read": 0.10, "write": 0.35, "execve": 0.45},
    },
    {
        "name": "keylogger",
        "pid_range": (9960, 9965),
        # Keylogger: extremely read-heavy
        "syscalls": {"open": 0.10, "read": 0.75, "write": 0.10, "execve": 0.05},
    },
    {
        "name": "data_exfil",
        "pid_range": (9950, 9955),
        # Data exfiltration: heavy read then heavy write
        "syscalls": {"open": 0.10, "read": 0.40, "write": 0.40, "execve": 0.10},
    },
]


class SyscallSimulator:
    """
    Generates simulated system call logs and appends them to a CSV file.
    
    Attributes:
        log_file (str): Path to the output CSV file.
        interval (float): Seconds between batches.
        batch_size (int): Number of entries per batch.
        _running (bool): Whether the simulator is actively running.
        _thread (threading.Thread): Background thread for continuous generation.
    """

    def __init__(
        self,
        log_file: str,
        interval: float = 2.0,
        batch_size: int = 5,
        suspicious_probability: float = 0.08,
    ):
        """
        Args:
            log_file: Path to the CSV output file.
            interval: Seconds between generating batches.
            batch_size: Number of log entries per batch.
            suspicious_probability: Chance (0-1) of including a suspicious process.
        """
        self.log_file = log_file
        self.interval = interval
        self.batch_size = batch_size
        self.suspicious_probability = suspicious_probability
        self._running = False
        self._thread: Optional[threading.Thread] = None

    def _ensure_file_exists(self):
        """Create the CSV file with headers if it doesn't exist."""
        os.makedirs(os.path.dirname(self.log_file), exist_ok=True)
        if not os.path.exists(self.log_file):
            with open(self.log_file, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(["timestamp", "pid", "process_name", "syscall_name"])

    def _pick_profile(self) -> dict:
        """
        Randomly pick a process profile.
        Occasionally returns a suspicious profile based on probability.
        """
        if random.random() < self.suspicious_probability:
            return random.choice(SUSPICIOUS_PROFILES)
        return random.choice(NORMAL_PROFILES)

    def _generate_entry(self) -> dict:
        """Generate a single simulated log entry."""
        profile = self._pick_profile()

        # Pick a random PID from the profile's range
        pid = random.randint(*profile["pid_range"])

        # Weighted random syscall selection
        syscalls = list(profile["syscalls"].keys())
        weights = list(profile["syscalls"].values())
        syscall = random.choices(syscalls, weights=weights, k=1)[0]

        return {
            "timestamp": f"{time.time():.9f}",
            "pid": pid,
            "process_name": profile["name"],
            "syscall_name": syscall,
        }

    def generate_batch(self) -> list:
        """
        Generate a batch of log entries and append them to the CSV file.
        
        Returns:
            List of generated entry dictionaries.
        """
        self._ensure_file_exists()

        # Variable batch size to create realistic activity spikes
        base = max(1, int(self.batch_size * 0.5))
        upper = int(self.batch_size * 2)
        if random.random() < 0.15:  # 15% chance of a high activity spike
            upper = self.batch_size * 6
            
        actual_batch_size = random.randint(base, upper)

        entries = [self._generate_entry() for _ in range(actual_batch_size)]

        # Append to CSV file
        with open(self.log_file, "a", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(
                f, fieldnames=["timestamp", "pid", "process_name", "syscall_name"]
            )
            for entry in entries:
                writer.writerow(entry)

        return entries

    def _run_loop(self):
        """Background loop that continuously generates log entries."""
        print(f"[Simulator] Started -- generating {self.batch_size} entries "
              f"every {self.interval}s")
        print(f"[Simulator] Writing to: {self.log_file}")
        print(f"[Simulator] Suspicious probability: "
              f"{self.suspicious_probability * 100:.0f}%")

        while self._running:
            try:
                entries = self.generate_batch()
                suspicious = [
                    e for e in entries
                    if e["process_name"] in [p["name"] for p in SUSPICIOUS_PROFILES]
                ]
                if suspicious:
                    names = set(e["process_name"] for e in suspicious)
                    print(f"[Simulator] [!] Generated suspicious activity: "
                          f"{', '.join(names)}")
            except Exception as e:
                print(f"[Simulator] Error: {e}")

            time.sleep(self.interval)

    def start(self):
        """Start the simulator in a background thread."""
        if self._running:
            print("[Simulator] Already running.")
            return

        self._running = True
        self._thread = threading.Thread(target=self._run_loop, daemon=True)
        self._thread.start()

    def stop(self):
        """Stop the simulator."""
        self._running = False
        if self._thread:
            self._thread.join(timeout=5)
        print("[Simulator] Stopped.")


# ─────────────────────────────────────────────
# Standalone usage: run the simulator directly
# ─────────────────────────────────────────────

if __name__ == "__main__":
    import sys

    # Default output path
    output = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "sample_data", "syscall_logs.csv"
    )

    print("=" * 50)
    print("  System Call Simulator")
    print("=" * 50)

    sim = SyscallSimulator(
        log_file=output,
        interval=1.0,
        batch_size=3,
        suspicious_probability=0.1,
    )

    try:
        sim.start()
        # Run until Ctrl+C
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[Simulator] Shutting down...")
        sim.stop()
