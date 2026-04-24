"""
main.py — FastAPI Backend Server for AI System Call Logger

Provides REST APIs and WebSocket endpoint for:
  - Fetching system call logs
  - Getting statistics
  - Running AI anomaly detection
  - Real-time log streaming
  - Exporting logs

Usage:
    cd backend
    uvicorn main:app --reload --host 0.0.0.0 --port 8000

    Or simply:
    python main.py
"""

import io
import sys

# Force UTF-8 stdout on Windows
if sys.stdout.encoding != 'utf-8':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')

import asyncio
import csv
import os
import signal
import time
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse, JSONResponse, HTMLResponse, FileResponse
from fastapi.staticfiles import StaticFiles

# ─────────────────────────────────────────────
# Add project root to path for imports
# ─────────────────────────────────────────────
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, project_root)

from backend.config import (
    LOG_FILE, MODEL_PATH, USE_SIMULATOR,
    SIMULATOR_INTERVAL, SIMULATOR_BATCH_SIZE,
    CORS_ORIGINS, HOST, PORT, WS_POLL_INTERVAL,
)
from backend.log_reader import LogReader
from backend.simulator import SyscallSimulator
from ai_model.model import SyscallAnomalyDetector


# ─────────────────────────────────────────────
# Global instances
# ─────────────────────────────────────────────

log_reader = LogReader(log_file=LOG_FILE)
simulator: Optional[SyscallSimulator] = None
detector = SyscallAnomalyDetector()

# Track connected WebSocket clients
ws_clients: list[WebSocket] = []


# ─────────────────────────────────────────────
# Application Lifecycle
# ─────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Startup/shutdown lifecycle handler.
    - Starts simulator if kernel module is not available
    - Loads trained AI model if available
    - Starts WebSocket broadcast loop
    """
    global simulator

    print("=" * 60)
    print("  AI System Call Logger -- Backend Server")
    print("=" * 60)

    # Start simulator if needed
    if USE_SIMULATOR:
        print("\n[SIM] Kernel module not detected. Starting simulator...")
        simulator = SyscallSimulator(
            log_file=LOG_FILE,
            interval=SIMULATOR_INTERVAL,
            batch_size=SIMULATOR_BATCH_SIZE,
            suspicious_probability=0.08,
        )
        simulator.start()
    else:
        print("\n[KERNEL] Kernel module detected at /proc/syscall_log")
        print("   Reading logs from kernel module.")

    # Load AI model if available
    if os.path.exists(MODEL_PATH):
        try:
            detector.load(MODEL_PATH)
            print(f"\n[MODEL] AI model loaded from: {MODEL_PATH}")
        except Exception as e:
            print(f"\n[WARN] Failed to load AI model: {e}")
            print("   Run 'python ai_model/train.py' to train the model.")
    else:
        print(f"\n[WARN] No trained model found at: {MODEL_PATH}")
        print("   Run 'python ai_model/train.py' to train the model.")

    # Start background WebSocket broadcast task
    broadcast_task = asyncio.create_task(ws_broadcast_loop())

    print(f"\n[START] Server running at http://{HOST}:{PORT}")
    print(f"[DOCS]  API docs at http://{HOST}:{PORT}/docs")
    print("=" * 60)

    yield  # Server is running

    # Shutdown
    broadcast_task.cancel()
    if simulator:
        simulator.stop()
    print("\n[STOP] Server shut down.")


# ─────────────────────────────────────────────
# FastAPI App
# ─────────────────────────────────────────────

app = FastAPI(
    title="AI System Call Logger API",
    description="Monitor, analyze, and detect anomalies in Linux system calls.",
    version="1.0.0",
    lifespan=lifespan,
)

# CORS middleware — allows the frontend to call the API
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ─────────────────────────────────────────────
# REST API Endpoints
# ─────────────────────────────────────────────

@app.get("/")
async def root():
    """Health check and API info."""
    return {
        "name": "AI System Call Logger API",
        "status": "running",
        "version": "1.0.0",
        "mode": "simulator" if USE_SIMULATOR else "kernel",
        "endpoints": {
            "logs": "/logs",
            "stats": "/stats",
            "analyze": "/analyze",
            "export": "/export",
            "websocket": "/ws/live",
            "docs": "/docs",
        }
    }


@app.get("/logs")
async def get_logs(
    pid: Optional[int] = Query(None, description="Filter by Process ID"),
    syscall: Optional[str] = Query(None, description="Filter by syscall name (open, read, write, execve)"),
    process: Optional[str] = Query(None, description="Filter by process name"),
    limit: Optional[int] = Query(None, description="Max number of entries to return", ge=1, le=10000),
):
    """
    GET /logs — Return system call log entries.
    
    Supports optional filtering by PID, syscall type, process name,
    and result count limiting.
    
    Returns:
        JSON with logs array and metadata.
    """
    entries = log_reader.read_filtered(
        pid=pid,
        syscall=syscall,
        process_name=process,
        limit=limit,
    )

    return {
        "total": len(entries),
        "filters": {
            "pid": pid,
            "syscall": syscall,
            "process": process,
            "limit": limit,
        },
        "logs": entries,
    }


@app.get("/stats")
async def get_stats():
    """
    GET /stats — Return statistics about system call logs.
    
    Returns:
        JSON with syscall counts, process counts, most frequent
        syscall, most active process, and time range.
    """
    stats = log_reader.get_stats()
    return stats


@app.post("/analyze")
async def analyze_logs():
    """
    POST /analyze — Run AI anomaly detection on current logs.
    
    Sends all current log data through the Isolation Forest model
    and returns per-process predictions with anomaly scores.
    
    Returns:
        JSON with analysis results, including flagged processes.
    """
    logs = log_reader.read_all()

    if not logs:
        return JSONResponse(
            status_code=400,
            content={"error": "No log data available for analysis."},
        )

    # Check if model is trained
    if not detector._is_trained:
        # Try to train on current data
        try:
            print("[API] No trained model — training on current data...")
            summary = detector.train(logs)
            print(f"[API] Model trained: {summary}")
        except Exception as e:
            return JSONResponse(
                status_code=500,
                content={"error": f"Failed to train model: {str(e)}"},
            )

    # Run predictions
    try:
        results = detector.predict(logs)
    except Exception as e:
        return JSONResponse(
            status_code=500,
            content={"error": f"Prediction failed: {str(e)}"},
        )

    anomalies = [r for r in results if r["is_anomaly"]]
    normal = [r for r in results if not r["is_anomaly"]]

    return {
        "timestamp": time.time(),
        "total_processes": len(results),
        "anomaly_count": len(anomalies),
        "normal_count": len(normal),
        "results": results,
        "anomalies": anomalies,
        "summary": {
            "most_suspicious": anomalies[0] if anomalies else None,
            "risk_distribution": {
                "high": len([r for r in results if r["risk_level"] == "high"]),
                "medium": len([r for r in results if r["risk_level"] == "medium"]),
                "low": len([r for r in results if r["risk_level"] == "low"]),
            }
        }
    }


@app.get("/export")
async def export_logs(
    format: str = Query("csv", description="Export format: csv"),
):
    """
    GET /export — Download logs as a CSV file.
    
    Returns:
        Streaming CSV file download.
    """
    logs = log_reader.read_all()

    if not logs:
        return JSONResponse(
            status_code=400,
            content={"error": "No log data to export."},
        )

    # Create CSV in memory
    output = io.StringIO()
    writer = csv.DictWriter(
        output,
        fieldnames=["timestamp", "pid", "process_name", "syscall_name"],
    )
    writer.writeheader()
    writer.writerows(logs)

    output.seek(0)

    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={
            "Content-Disposition": f"attachment; filename=syscall_logs_export.csv"
        },
    )


# ─────────────────────────────────────────────
# WebSocket — Real-time Log Streaming
# ─────────────────────────────────────────────

@app.post("/block/{pid}")
async def block_process(pid: int):
    """
    POST /block/{pid} — Terminate an anomalous process.
    
    Sends SIGKILL (or SIGTERM on Windows) to the specified PID.
    
    Returns:
        JSON with success status.
    """
    try:
        if USE_SIMULATOR:
            # In simulator mode, we just pretend it was blocked because
            # PIDs generated by the simulator don't actually exist
            return {"success": True, "message": f"Simulated blocking of process {pid}", "simulated": True}
        
        # Kill the real process
        sig = getattr(signal, "SIGKILL", signal.SIGTERM)
        os.kill(pid, sig)
        return {"success": True, "message": f"Successfully terminated process {pid}", "simulated": False}
    except ProcessLookupError:
        return JSONResponse(
            status_code=404,
            content={"error": f"Process {pid} not found. It may have already terminated."}
        )
    except PermissionError:
        return JSONResponse(
            status_code=403,
            content={"error": f"Permission denied to terminate process {pid}."}
        )
    except Exception as e:
        return JSONResponse(
            status_code=500,
            content={"error": f"Failed to terminate process {pid}: {str(e)}"}
        )


@app.websocket("/ws/live")
async def websocket_live(websocket: WebSocket):
    """
    WebSocket endpoint for real-time log streaming.
    
    Clients connect and receive new log entries as they appear.
    Supports sending filter commands from the client.
    """
    await websocket.accept()
    ws_clients.append(websocket)
    print(f"[WS] Client connected. Total clients: {len(ws_clients)}")

    # Send initial batch of recent logs
    try:
        recent = log_reader.read_filtered(limit=50)
        await websocket.send_json({
            "type": "initial",
            "logs": recent,
            "total": len(log_reader.read_all()),
        })
    except Exception:
        pass

    try:
        while True:
            # Keep connection alive by waiting for client messages
            # Clients can send filter updates
            try:
                data = await asyncio.wait_for(
                    websocket.receive_text(), timeout=30
                )
                # Client can send "ping" to keep alive
                if data == "ping":
                    await websocket.send_json({"type": "pong"})
            except asyncio.TimeoutError:
                # Send heartbeat
                await websocket.send_json({"type": "heartbeat"})
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        if websocket in ws_clients:
            ws_clients.remove(websocket)
        print(f"[WS] Client disconnected. Total clients: {len(ws_clients)}")


async def ws_broadcast_loop():
    """
    Background task that broadcasts new log entries to all
    connected WebSocket clients.
    """
    last_count = len(log_reader.read_all())

    while True:
        try:
            await asyncio.sleep(WS_POLL_INTERVAL)

            if not ws_clients:
                # Update count even with no clients
                last_count = len(log_reader.read_all())
                continue

            # Check for new entries
            new_entries = log_reader.get_new_entries(last_count)
            current_count = len(log_reader.read_all())

            if new_entries:
                message = {
                    "type": "update",
                    "new_logs": new_entries,
                    "total": current_count,
                }

                # Broadcast to all connected clients
                disconnected = []
                for client in ws_clients:
                    try:
                        await client.send_json(message)
                    except Exception:
                        disconnected.append(client)

                # Clean up disconnected clients
                for client in disconnected:
                    ws_clients.remove(client)

                last_count = current_count

        except asyncio.CancelledError:
            break
        except Exception as e:
            print(f"[WS] Broadcast error: {e}")
            await asyncio.sleep(5)


# ─────────────────────────────────────────────
# Frontend — Serve Dashboard
# ─────────────────────────────────────────────

# Path to frontend directory
FRONTEND_DIR = os.path.join(project_root, "frontend")

# Serve static files (CSS, JS) from frontend directory
app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")


@app.get("/dashboard", response_class=HTMLResponse)
async def serve_dashboard():
    """
    GET /dashboard — Serve the frontend dashboard HTML page.
    Access the dashboard at: http://localhost:8000/dashboard
    """
    html_path = os.path.join(FRONTEND_DIR, "index.html")
    with open(html_path, "r", encoding="utf-8") as f:
        html_content = f.read()
    return HTMLResponse(content=html_content)


@app.get("/styles.css")
async def serve_css():
    """Serve the dashboard stylesheet."""
    return FileResponse(
        os.path.join(FRONTEND_DIR, "styles.css"),
        media_type="text/css",
    )


@app.get("/app.js")
async def serve_js():
    """Serve the dashboard JavaScript."""
    return FileResponse(
        os.path.join(FRONTEND_DIR, "app.js"),
        media_type="application/javascript",
    )


# ─────────────────────────────────────────────
# Run Server
# ─────────────────────────────────────────────

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "main:app",
        host=HOST,
        port=PORT,
        reload=True,
        log_level="info",
    )
