# 🛡️ AI-Based System Call Logger and Analyzer

A full-stack system that monitors Linux system calls via a kernel module, logs and analyzes them with a Python backend + machine learning model, and displays results on a real-time web dashboard.

![Architecture](https://img.shields.io/badge/Architecture-Full%20Stack-blue)
![AI](https://img.shields.io/badge/AI-Isolation%20Forest-green)
![License](https://img.shields.io/badge/License-MIT-yellow)

---

## 📁 Project Structure

```
Ai_System_logger/
├── README.md                 # This file
├── requirements.txt          # Python dependencies
│
├── kernel/                   # Linux kernel module (C)
│   ├── syscall_logger.c      # Kprobe-based syscall interceptor
│   ├── Makefile              # Build system
│   └── README.md             # Kernel module instructions
│
├── backend/                  # Python FastAPI server
│   ├── main.py               # API server + WebSocket
│   ├── log_reader.py         # Log file parser
│   ├── simulator.py          # Fake log generator (for testing)
│   └── config.py             # Configuration
│
├── ai_model/                 # Machine learning model
│   ├── model.py              # Isolation Forest wrapper
│   ├── train.py              # Training script
│   └── trained_model.pkl     # Saved model (generated)
│
├── frontend/                 # Web dashboard
│   ├── index.html            # Dashboard page
│   ├── styles.css            # Dark-mode glassmorphism styles
│   └── app.js                # Dashboard logic + charts
│
└── sample_data/              # Sample/test data
    └── syscall_logs.csv      # Sample log file
```

---

## 🚀 Quick Start

### Prerequisites

- **Python 3.9+** (for backend + AI model)
- **Linux** (for kernel module — Ubuntu 20.04+ recommended, or use VirtualBox)
- **Web browser** (for frontend dashboard)

### 1. Install Python Dependencies

```bash
cd Ai_System_logger
pip install -r requirements.txt
```

### 2. Train the AI Model

```bash
python ai_model/train.py
```

This trains the Isolation Forest on the sample data and saves `trained_model.pkl`.

### 3. Start the Backend Server

```bash
cd backend
python main.py
```

The server starts at **http://localhost:8000**.

- If you're on Linux with the kernel module loaded, it reads from `/proc/syscall_log`
- Otherwise, the **simulator** automatically starts and generates fake logs

API docs are available at **http://localhost:8000/docs** (Swagger UI).

### 4. Open the Frontend Dashboard

Open `frontend/index.html` in your web browser:

```bash
# On Linux
xdg-open frontend/index.html

# Or simply double-click the file in your file manager
```

> **Note:** The frontend connects to `http://localhost:8000`. Ensure the backend is running first.

---

## 🔧 Kernel Module (Linux Only)

### Build

```bash
# Install kernel headers
sudo apt update
sudo apt install linux-headers-$(uname -r) build-essential

# Build the module
cd kernel
make
```

### Load

```bash
sudo insmod syscall_logger.ko
```

### View Logs

```bash
cat /proc/syscall_log
```

### Copy Logs for Backend

```bash
cat /proc/syscall_log > ../sample_data/syscall_logs.csv
```

### Unload

```bash
sudo rmmod syscall_logger
```

See [kernel/README.md](kernel/README.md) for detailed instructions and troubleshooting.

---

## ⚙️ Backend API

| Endpoint       | Method | Description                                      |
|----------------|--------|--------------------------------------------------|
| `/`            | GET    | Health check and API info                        |
| `/logs`        | GET    | Return logs (filterable by `pid`, `syscall`, `process`, `limit`) |
| `/stats`       | GET    | Return statistics (top syscall, most active process, counts) |
| `/analyze`     | POST   | Run AI anomaly detection on current logs         |
| `/export`      | GET    | Download logs as CSV file                        |
| `/ws/live`     | WS     | WebSocket endpoint for real-time log streaming   |

### Example API Calls

```bash
# Get all logs
curl http://localhost:8000/logs

# Get logs filtered by PID
curl http://localhost:8000/logs?pid=1001

# Get statistics
curl http://localhost:8000/stats

# Run AI analysis
curl -X POST http://localhost:8000/analyze

# Export logs as CSV
curl -O http://localhost:8000/export
```

---

## 🤖 AI Model

The anomaly detection model uses **scikit-learn's Isolation Forest** algorithm.

### How It Works

1. **Feature Extraction:** For each process, the model computes:
   - Syscall counts (open, read, write, execve)
   - Syscall ratios (what fraction of calls are each type)
   - Call diversity (how many different syscall types are used)
   - Call rate (calls per second)

2. **Training:** The model learns what "normal" process behavior looks like from the training data.

3. **Prediction:** New processes are scored against the learned patterns. Processes that deviate significantly are flagged as anomalies.

### Output

Each process gets:
- **Anomaly Score** — Lower = more anomalous (negative = flagged)
- **Risk Level** — `low`, `medium`, or `high`
- **Is Anomaly** — Boolean flag

### Retraining

```bash
# Generate new sample data (optional)
python backend/simulator.py

# Retrain the model
python ai_model/train.py
```

---

## 🌐 Frontend Dashboard

The dashboard features:

- 📋 **Live System Call Logs** — Real-time table with filtering by PID, process, and syscall type
- 📊 **Syscall Distribution** — Doughnut chart showing syscall type frequencies
- ⚙️ **Top Processes** — Horizontal bar chart of most active processes
- 🤖 **AI Detection Results** — Anomaly cards with risk scores and color-coded alerts
- 🔴 **Suspicious Highlighting** — Flagged processes are highlighted in red
- 📥 **Export** — Download logs as CSV
- 🔔 **Toast Alerts** — Real-time notifications for suspicious activity

---

## 🔗 Data Flow

```
┌─────────────┐     CSV      ┌─────────────┐    Isolation    ┌──────────┐
│   Kernel    │───────────▶  │   Backend   │───  Forest  ──▶ │ AI Model │
│  Module (C) │  /proc/log   │  (FastAPI)  │                 │ (sklearn)│
└─────────────┘              └──────┬──────┘                 └──────────┘
                                    │
       ┌────────────────────────────┤
       │  REST API + WebSocket      │
       ▼                            │
┌─────────────┐              ┌──────┴──────┐
│  Frontend   │◀────────────▶│  Simulator  │
│ (Dashboard) │   (fallback)  │  (Python)  │
└─────────────┘              └─────────────┘
```

---

## 🧪 Testing with Simulator

If you don't have a Linux kernel module loaded, the backend automatically starts a **simulator** that generates realistic fake system call logs, including occasional suspicious processes like:

- `xmrig_miner` — Simulated cryptominer
- `rootkit_loader` — Simulated rootkit behavior
- `rev_shell` — Simulated reverse shell
- `keylogger` — Simulated keylogger
- `data_exfil` — Simulated data exfiltration

This allows you to test the full pipeline (AI detection, dashboard, alerts) on any platform.

---

## 📝 License

MIT License — feel free to use, modify, and distribute this project.

---

## 🙏 Acknowledgments

- [scikit-learn](https://scikit-learn.org/) — Machine learning library
- [FastAPI](https://fastapi.tiangolo.com/) — Modern Python web framework
- [Chart.js](https://www.chartjs.org/) — JavaScript charting library
- Linux kernel documentation for kprobes
