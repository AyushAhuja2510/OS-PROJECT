"""
config.py — Configuration for the AI System Call Logger Backend

Contains all configurable paths, toggle for simulator mode,
and server settings.
"""

import os

# ─────────────────────────────────────────────
# Paths
# ─────────────────────────────────────────────

# Base directory (project root)
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Path to the CSV log file
LOG_FILE = os.path.join(BASE_DIR, "sample_data", "syscall_logs.csv")

# Path to the trained AI model
MODEL_PATH = os.path.join(BASE_DIR, "ai_model", "trained_model.pkl")

# Path to /proc/syscall_log (Linux kernel module output)
PROC_LOG_PATH = "/proc/syscall_log"

# ─────────────────────────────────────────────
# Mode Configuration
# ─────────────────────────────────────────────

# Set to True to use the simulator instead of real kernel logs.
# Auto-detected: uses simulator on non-Linux systems or when
# the kernel module is not loaded.
USE_SIMULATOR = not os.path.exists(PROC_LOG_PATH)

# How often the simulator generates new entries (seconds)
SIMULATOR_INTERVAL = 2.0

# How many entries the simulator generates per interval
SIMULATOR_BATCH_SIZE = 5

# ─────────────────────────────────────────────
# Server Settings
# ─────────────────────────────────────────────

HOST = "0.0.0.0"
PORT = 8000

# CORS origins (add your frontend URL here)
CORS_ORIGINS = [
    "http://localhost:5500",
    "http://127.0.0.1:5500",
    "http://localhost:8080",
    "http://127.0.0.1:8080",
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "*",  # Allow all origins for development
]

# ─────────────────────────────────────────────
# WebSocket Settings
# ─────────────────────────────────────────────

# How often to check for new log entries (seconds)
WS_POLL_INTERVAL = 1.0
