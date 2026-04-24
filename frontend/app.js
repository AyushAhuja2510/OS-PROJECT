/**
 * app.js — AI System Call Logger Dashboard Application
 *
 * Handles:
 *   - Fetching logs, stats, and analysis from the backend API
 *   - WebSocket connection for real-time log streaming
 *   - Chart.js visualizations (syscall distribution, top processes)
 *   - Log table rendering with filtering
 *   - AI anomaly detection result display
 *   - Toast notification system
 *
 * Dependencies: Chart.js (loaded via CDN in index.html)
 */

// ═══════════════════════════════════════════════════════════
// Configuration
// ═══════════════════════════════════════════════════════════

const CONFIG = {
    // Backend API URL — change if your backend runs elsewhere
    API_BASE: "http://localhost:8000",
    WS_URL: "ws://localhost:8000/ws/live",

    // Auto-refresh intervals (milliseconds)
    STATS_REFRESH: 5000,    // Refresh stats every 5s
    LOGS_REFRESH: 3000,     // Refresh logs every 3s (fallback if WS fails)

    // Toast auto-dismiss time (milliseconds)
    TOAST_DURATION: 5000,

    // Chart colors
    COLORS: {
        cyan: "#00d4ff",
        purple: "#7c3aed",
        rose: "#f43f5e",
        emerald: "#10b981",
        amber: "#f59e0b",
        blue: "#3b82f6",
        pink: "#ec4899",
        teal: "#14b8a6",
    },
};

// ═══════════════════════════════════════════════════════════
// State
// ═══════════════════════════════════════════════════════════

const state = {
    logs: [],
    stats: null,
    analysisResults: null,
    wsConnected: false,
    ws: null,
    charts: {
        syscall: null,
        processes: null,
        timeline: null,
    },
    filters: {
        pid: null,
        syscall: null,
        process: null,
        limit: 100,
    },
    refreshTimers: {},
    // Track known suspicious process names for table highlighting
    suspiciousProcesses: new Set(),
    lastReportedSuspicious: {},
    alertsEnabled: true,
};

// ═══════════════════════════════════════════════════════════
// Initialization
// ═══════════════════════════════════════════════════════════

document.addEventListener("DOMContentLoaded", () => {
    console.log("🛡️ AI System Call Logger — Dashboard Initialized");

    // Bind event listeners
    bindEvents();

    // Initial data load
    fetchStats();
    fetchLogs();

    // Initialize charts
    initCharts();

    // Connect WebSocket
    connectWebSocket();

    // Start auto-refresh timers
    state.refreshTimers.stats = setInterval(fetchStats, CONFIG.STATS_REFRESH);
});

// ═══════════════════════════════════════════════════════════
// Event Binding
// ═══════════════════════════════════════════════════════════

function bindEvents() {
    // Analyze buttons
    document.getElementById("btn-analyze").addEventListener("click", runAnalysis);
    document.getElementById("btn-analyze-2").addEventListener("click", runAnalysis);

    // Stop Analysis buttons
    document.getElementById("btn-stop-analyze").addEventListener("click", stopAnalysis);
    document.getElementById("btn-stop-analyze-2").addEventListener("click", stopAnalysis);

    // Export button
    document.getElementById("btn-export").addEventListener("click", exportLogs);

    // Toggle alerts button
    document.getElementById("btn-toggle-alerts").addEventListener("click", toggleAlerts);

    // Refresh logs button
    document.getElementById("btn-refresh-logs").addEventListener("click", fetchLogs);

    // Clear filters button
    document.getElementById("btn-clear-filters").addEventListener("click", clearFilters);

    // Filter inputs (debounced)
    const filterPid = document.getElementById("filter-pid");
    const filterProcess = document.getElementById("filter-process");
    const filterSyscall = document.getElementById("filter-syscall");
    const filterLimit = document.getElementById("filter-limit");

    let filterTimeout;
    const debouncedFilter = () => {
        clearTimeout(filterTimeout);
        filterTimeout = setTimeout(() => {
            state.filters.pid = filterPid.value ? parseInt(filterPid.value) : null;
            state.filters.process = filterProcess.value || null;
            state.filters.syscall = filterSyscall.value || null;
            state.filters.limit = filterLimit.value ? parseInt(filterLimit.value) : null;
            fetchLogs();
        }, 400);
    };

    filterPid.addEventListener("input", debouncedFilter);
    filterProcess.addEventListener("input", debouncedFilter);
    filterSyscall.addEventListener("change", debouncedFilter);
    filterLimit.addEventListener("change", debouncedFilter);
}

// ═══════════════════════════════════════════════════════════
// API Calls
// ═══════════════════════════════════════════════════════════

/**
 * Fetch log entries from GET /logs with current filters.
 */
async function fetchLogs() {
    try {
        const params = new URLSearchParams();
        if (state.filters.pid) params.set("pid", state.filters.pid);
        if (state.filters.syscall) params.set("syscall", state.filters.syscall);
        if (state.filters.process) params.set("process", state.filters.process);
        if (state.filters.limit) params.set("limit", state.filters.limit);

        const url = `${CONFIG.API_BASE}/logs?${params.toString()}`;
        const res = await fetch(url);

        if (!res.ok) throw new Error(`HTTP ${res.status}`);

        const data = await res.json();
        state.logs = data.logs || [];

        renderLogTable(state.logs);
        updateTimeline(state.logs);
        updateLogCount(data.total);
        updateStatus("connected");

    } catch (err) {
        console.error("[fetchLogs]", err);
        updateStatus("error");
    }
}

/**
 * Fetch statistics from GET /stats.
 */
async function fetchStats() {
    try {
        const res = await fetch(`${CONFIG.API_BASE}/stats`);
        if (!res.ok) throw new Error(`HTTP ${res.status}`);

        const data = await res.json();
        state.stats = data;

        renderStats(data);
        updateCharts(data);
        updateStatus("connected");

    } catch (err) {
        console.error("[fetchStats]", err);
        updateStatus("error");
    }
}

/**
 * Run AI analysis via POST /analyze.
 */
async function runAnalysis() {
    const btn = document.getElementById("btn-analyze");
    const btn2 = document.getElementById("btn-analyze-2");

    // Set loading state
    btn.classList.add("btn-loading");
    btn.textContent = "🤖 Analyzing...";
    btn2.classList.add("btn-loading");
    btn2.textContent = "⚡ Analyzing...";

    showToast("info", "AI Analysis", "Running anomaly detection on current logs...");

    try {
        const res = await fetch(`${CONFIG.API_BASE}/analyze`, { method: "POST" });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);

        const data = await res.json();
        state.analysisResults = data;

        // Track suspicious processes for table highlighting
        state.suspiciousProcesses.clear();
        if (data.anomalies) {
            data.anomalies.forEach(a => {
                state.suspiciousProcesses.add(a.process_name);
            });
        }

        renderAnalysisResults(data);
        renderLogTable(state.logs); // Re-render to highlight suspicious rows
        updateTimeline(state.logs); // Update timeline to show anomalies

        // Update anomaly stat card
        document.getElementById("stat-anomalies-value").textContent = data.anomaly_count || 0;
        document.getElementById("stat-anomalies-detail").textContent =
            `${data.normal_count || 0} normal, ${data.anomaly_count || 0} flagged`;

        // Show stop analysis buttons
        document.getElementById("btn-stop-analyze").style.display = "inline-flex";
        document.getElementById("btn-stop-analyze-2").style.display = "inline-flex";

        // Show appropriate toast
        if (data.anomaly_count > 0) {
            showToast("danger", "⚠ Anomalies Detected!",
                `Found ${data.anomaly_count} suspicious process(es). Check results below.`);
        } else {
            showToast("success", "All Clear",
                "No anomalous behavior detected in current logs.");
        }

    } catch (err) {
        console.error("[runAnalysis]", err);
        showToast("danger", "Analysis Failed",
            "Could not connect to the backend. Is the server running?");
    } finally {
        btn.classList.remove("btn-loading");
        btn.textContent = "🤖 Run AI Analysis";
        btn2.classList.remove("btn-loading");
        btn2.textContent = "⚡ Analyze Now";
    }
}

/**
 * Stop AI Analysis: Clear results and revert UI
 */
function stopAnalysis() {
    state.analysisResults = null;
    state.suspiciousProcesses.clear();
    
    // Hide stop analysis buttons
    document.getElementById("btn-stop-analyze").style.display = "none";
    document.getElementById("btn-stop-analyze-2").style.display = "none";
    
    // Reset anomaly stat card
    document.getElementById("stat-anomalies-value").textContent = "—";
    document.getElementById("stat-anomalies-detail").textContent = "run analysis to detect";

    // Clear UI components
    renderAnalysisResults(null);
    renderLogTable(state.logs);
    updateTimeline(state.logs);
    updateCharts(state.stats); // Re-render to clear red bars if any
    
    showToast("info", "Analysis Stopped", "Cleared all anomaly detection results and alerts.");
}

/**
 * Export logs as CSV download via GET /export.
 */
async function exportLogs() {
    try {
        showToast("info", "Export", "Downloading logs as CSV...");

        const res = await fetch(`${CONFIG.API_BASE}/export`);
        if (!res.ok) throw new Error(`HTTP ${res.status}`);

        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `syscall_logs_${Date.now()}.csv`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);

        showToast("success", "Export Complete", "Logs downloaded successfully.");

    } catch (err) {
        console.error("[exportLogs]", err);
        showToast("danger", "Export Failed", "Could not download logs.");
    }
}

function toggleAlerts() {
    state.alertsEnabled = !state.alertsEnabled;
    const btn = document.getElementById("btn-toggle-alerts");
    if (state.alertsEnabled) {
        btn.innerHTML = "🔔 Alerts: On";
    } else {
        btn.innerHTML = "🔕 Alerts: Off";
    }
}

/**
 * Block an anomalous process via POST /block/{pid}
 */
async function blockProcess(pid, processName) {
    if (!confirm(`Are you sure you want to terminate process '${processName}' (PID: ${pid})?`)) {
        return;
    }

    try {
        showToast("info", "Terminating Process", `Sending kill signal to PID ${pid}...`);
        
        const res = await fetch(`${CONFIG.API_BASE}/block/${pid}`, { method: "POST" });
        const data = await res.json();
        
        if (!res.ok) {
            throw new Error(data.error || `HTTP ${res.status}`);
        }

        if (data.simulated) {
            showToast("success", "Process Terminated (Simulated)", data.message);
        } else {
            showToast("success", "Process Terminated", data.message);
        }

        // Refresh logs after blocking to see if activity stops
        setTimeout(fetchLogs, 1000);

    } catch (err) {
        console.error("[blockProcess]", err);
        showToast("danger", "Failed to Terminate", err.message);
    }
}

// ═══════════════════════════════════════════════════════════
// WebSocket — Real-time Updates
// ═══════════════════════════════════════════════════════════

function connectWebSocket() {
    try {
        state.ws = new WebSocket(CONFIG.WS_URL);

        state.ws.onopen = () => {
            console.log("[WS] Connected");
            state.wsConnected = true;
            updateStatus("connected");

            // Stop fallback polling
            if (state.refreshTimers.logs) {
                clearInterval(state.refreshTimers.logs);
            }
        };

        state.ws.onmessage = (event) => {
            try {
                const data = JSON.parse(event.data);

                if (data.type === "initial") {
                    // Initial batch of logs
                    state.logs = data.logs || [];
                    renderLogTable(state.logs);
                    updateTimeline(state.logs);
                    updateLogCount(data.total);
                }

                if (data.type === "update" && data.new_logs) {
                    // Filter new entries locally
                    let filteredNewLogs = data.new_logs;
                    if (state.filters.pid) {
                        filteredNewLogs = filteredNewLogs.filter(l => l.pid === state.filters.pid);
                    }
                    if (state.filters.syscall) {
                        filteredNewLogs = filteredNewLogs.filter(l => l.syscall_name === state.filters.syscall);
                    }
                    if (state.filters.process) {
                        const search = state.filters.process.toLowerCase();
                        filteredNewLogs = filteredNewLogs.filter(l => l.process_name.toLowerCase().includes(search));
                    }
                    
                    if (filteredNewLogs.length > 0) {
                        // Append new entries
                        state.logs = [...state.logs, ...filteredNewLogs];

                        // Trim to limit if set
                        if (state.filters.limit && state.logs.length > state.filters.limit) {
                            state.logs = state.logs.slice(-state.filters.limit);
                        }

                        renderLogTable(state.logs);
                        updateTimeline(state.logs);
                        updateLogCount(data.total);
                    }

                    // Check if new entries contain suspicious processes
                    const suspicious = data.new_logs.filter(
                        l => state.suspiciousProcesses.has(l.process_name)
                    );
                    if (suspicious.length > 0) {
                        const names = [...new Set(suspicious.map(s => s.process_name))];
                        const newNames = names.filter(name => {
                            const lastReport = state.lastReportedSuspicious[name] || 0;
                            if (Date.now() - lastReport > 30000) { // 30 sec cooldown
                                state.lastReportedSuspicious[name] = Date.now();
                                return true;
                            }
                            return false;
                        });

                        if (newNames.length > 0 && state.alertsEnabled) {
                            showToast("warning", "⚠ Suspicious Activity",
                                `Detected activity from: ${newNames.join(", ")}`);
                        }
                    }
                }

                if (data.type === "heartbeat") {
                    // Send pong to keep alive
                    state.ws.send("ping");
                }
            } catch (e) {
                // Ignore parse errors
            }
        };

        state.ws.onclose = () => {
            console.log("[WS] Disconnected");
            state.wsConnected = false;
            updateStatus("disconnected");

            // Start fallback polling
            state.refreshTimers.logs = setInterval(fetchLogs, CONFIG.LOGS_REFRESH);

            // Reconnect after delay
            setTimeout(connectWebSocket, 5000);
        };

        state.ws.onerror = () => {
            state.wsConnected = false;
            updateStatus("error");
            // Start fallback polling
            if (!state.refreshTimers.logs) {
                state.refreshTimers.logs = setInterval(fetchLogs, CONFIG.LOGS_REFRESH);
            }
        };

    } catch (err) {
        console.error("[WS] Failed to connect:", err);
        // Fall back to polling
        state.refreshTimers.logs = setInterval(fetchLogs, CONFIG.LOGS_REFRESH);
    }
}

// ═══════════════════════════════════════════════════════════
// Rendering — Stats
// ═══════════════════════════════════════════════════════════

function renderStats(data) {
    // Total entries
    document.getElementById("stat-total-value").textContent =
        formatNumber(data.total_entries || 0);
    document.getElementById("stat-total-detail").textContent =
        `${Object.keys(data.syscall_counts || {}).length} syscall types`;

    // Unique processes
    document.getElementById("stat-processes-value").textContent =
        data.unique_pids || 0;
    document.getElementById("stat-processes-detail").textContent =
        data.most_active_process ? `Most active: ${data.most_active_process}` : "—";

    // Top syscall
    document.getElementById("stat-syscall-value").textContent =
        data.most_frequent_syscall || "—";
    const topCount = data.syscall_counts?.[data.most_frequent_syscall] || 0;
    document.getElementById("stat-syscall-detail").textContent =
        topCount ? `${formatNumber(topCount)} calls` : "—";
}

// ═══════════════════════════════════════════════════════════
// Rendering — Log Table
// ═══════════════════════════════════════════════════════════

function renderLogTable(logs) {
    const tbody = document.getElementById("log-tbody");
    const emptyState = document.getElementById("logs-empty");

    if (!logs || logs.length === 0) {
        tbody.innerHTML = "";
        emptyState.style.display = "flex";
        return;
    }

    emptyState.style.display = "none";

    // Build HTML (reversed so newest appears first)
    const reversed = [...logs].reverse();
    const html = reversed.map((entry, idx) => {
        const isSuspicious = state.suspiciousProcesses.has(entry.process_name);
        const rowClass = isSuspicious ? "suspicious" : "";
        const time = formatTimestamp(entry.timestamp);
        const syscallClass = entry.syscall_name;

        return `<tr class="${rowClass}">
            <td>${logs.length - idx}</td>
            <td>${time}</td>
            <td>${entry.pid}</td>
            <td>${entry.process_name}</td>
            <td><span class="syscall-badge ${syscallClass}">${entry.syscall_name}</span></td>
        </tr>`;
    }).join("");

    tbody.innerHTML = html;
}

function updateLogCount(total) {
    document.getElementById("log-count-text").textContent =
        `${formatNumber(total)} entries`;
}

// ═══════════════════════════════════════════════════════════
// Rendering — Charts
// ═══════════════════════════════════════════════════════════

function initCharts() {
    // Chart.js global defaults for dark theme
    Chart.defaults.color = "#94a3b8";
    Chart.defaults.borderColor = "rgba(100, 116, 139, 0.15)";
    Chart.defaults.font.family = "'Inter', sans-serif";

    // ── Activity Timeline Chart (Line) ──
    const timelineCtx = document.getElementById("chart-timeline").getContext("2d");
    state.charts.timeline = new Chart(timelineCtx, {
        type: "line",
        data: {
            labels: [],
            datasets: [
                {
                    label: "Total Syscalls",
                    data: [],
                    borderColor: CONFIG.COLORS.cyan,
                    backgroundColor: "rgba(0, 212, 255, 0.1)",
                    borderWidth: 2,
                    fill: true,
                    tension: 0.3,
                    pointRadius: 0,
                    pointHoverRadius: 4,
                },
                {
                    label: "Anomalous Processes Syscalls",
                    data: [],
                    borderColor: CONFIG.COLORS.rose,
                    backgroundColor: "rgba(244, 63, 94, 0.1)",
                    borderWidth: 2,
                    fill: true,
                    tension: 0.3,
                    pointRadius: 0,
                    pointHoverRadius: 4,
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            interaction: {
                mode: "index",
                intersect: false,
            },
            plugins: {
                legend: { position: "top", labels: { usePointStyle: true, boxWidth: 8, font: {size: 11} } },
                tooltip: {
                    backgroundColor: "rgba(15, 23, 42, 0.95)",
                    titleFont: { size: 12 },
                    bodyFont: { size: 12 },
                    padding: 10,
                }
            },
            scales: {
                x: {
                    grid: { color: "rgba(100, 116, 139, 0.08)" },
                    ticks: { maxTicksLimit: 10, font: { size: 10 } }
                },
                y: {
                    grid: { color: "rgba(100, 116, 139, 0.08)" },
                    beginAtZero: true,
                    ticks: { font: { size: 10 } }
                }
            },
            animation: { duration: 0 } // Disable animation for live updates
        }
    });

    // ── Syscall Distribution (Doughnut) ──
    const syscallCtx = document.getElementById("chart-syscall").getContext("2d");
    state.charts.syscall = new Chart(syscallCtx, {
        type: "doughnut",
        data: {
            labels: ["open", "read", "write", "execve"],
            datasets: [{
                data: [0, 0, 0, 0],
                backgroundColor: [
                    CONFIG.COLORS.cyan,
                    CONFIG.COLORS.emerald,
                    CONFIG.COLORS.amber,
                    CONFIG.COLORS.purple,
                ],
                borderColor: "rgba(6, 10, 20, 0.8)",
                borderWidth: 3,
                hoverBorderWidth: 0,
                hoverOffset: 8,
            }],
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: "65%",
            plugins: {
                legend: {
                    position: "bottom",
                    labels: {
                        padding: 16,
                        usePointStyle: true,
                        pointStyleWidth: 10,
                        font: { size: 12, weight: 500 },
                    },
                },
                tooltip: {
                    backgroundColor: "rgba(15, 23, 42, 0.95)",
                    borderColor: "rgba(100, 116, 139, 0.3)",
                    borderWidth: 1,
                    titleFont: { size: 13, weight: 600 },
                    bodyFont: { size: 12 },
                    padding: 12,
                    cornerRadius: 8,
                    callbacks: {
                        label: (ctx) => {
                            const total = ctx.dataset.data.reduce((a, b) => a + b, 0);
                            const pct = total ? ((ctx.raw / total) * 100).toFixed(1) : 0;
                            return ` ${ctx.label}: ${formatNumber(ctx.raw)} (${pct}%)`;
                        },
                    },
                },
            },
            animation: {
                animateRotate: true,
                animateScale: true,
                duration: 800,
            },
        },
    });

    // ── Top Processes (Horizontal Bar) ──
    const processCtx = document.getElementById("chart-processes").getContext("2d");
    state.charts.processes = new Chart(processCtx, {
        type: "bar",
        data: {
            labels: [],
            datasets: [{
                label: "System Calls",
                data: [],
                backgroundColor: createGradientArray(processCtx, 10),
                borderRadius: 6,
                borderSkipped: false,
                barThickness: 18,
                maxBarThickness: 24,
            }],
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            indexAxis: "y",
            plugins: {
                legend: { display: false },
                tooltip: {
                    backgroundColor: "rgba(15, 23, 42, 0.95)",
                    borderColor: "rgba(100, 116, 139, 0.3)",
                    borderWidth: 1,
                    titleFont: { size: 13, weight: 600 },
                    bodyFont: { size: 12 },
                    padding: 12,
                    cornerRadius: 8,
                },
            },
            scales: {
                x: {
                    grid: { color: "rgba(100, 116, 139, 0.08)" },
                    ticks: { font: { size: 11 } },
                },
                y: {
                    grid: { display: false },
                    ticks: {
                        font: { size: 11, family: "'JetBrains Mono', monospace" },
                        color: (ctx) => {
                            const label = ctx.tick?.label || "";
                            return state.suspiciousProcesses.has(label)
                                ? CONFIG.COLORS.rose
                                : "#94a3b8";
                        },
                    },
                },
            },
            animation: { duration: 600 },
        },
    });
}

function updateTimeline(logs) {
    if (!state.charts.timeline || !logs || logs.length === 0) return;

    const bucketDuration = 2; // seconds

    const minTs = Math.min(...logs.map(l => l.timestamp));
    const maxTs = Math.max(...logs.map(l => l.timestamp));
    
    const startWindow = Math.floor(minTs / bucketDuration) * bucketDuration;
    const endWindow = Math.floor(maxTs / bucketDuration) * bucketDuration;
    
    const buckets = {};
    for (let t = startWindow; t <= endWindow; t += bucketDuration) {
        buckets[t] = { total: 0, anomalies: 0 };
    }
    
    logs.forEach(l => {
        const t = Math.floor(l.timestamp / bucketDuration) * bucketDuration;
        if (buckets[t]) {
            buckets[t].total += 1;
            if (state.suspiciousProcesses.has(l.process_name)) {
                buckets[t].anomalies += 1;
            }
        }
    });
    
    const labels = [];
    const totalData = [];
    const anomalyData = [];
    
    Object.keys(buckets).sort((a, b) => a - b).forEach(t => {
        const date = new Date(t * 1000);
        const hours = String(date.getHours()).padStart(2, "0");
        const mins = String(date.getMinutes()).padStart(2, "0");
        const secs = String(date.getSeconds()).padStart(2, "0");
        labels.push(`${hours}:${mins}:${secs}`);
        
        totalData.push(buckets[t].total);
        anomalyData.push(buckets[t].anomalies);
    });

    state.charts.timeline.data.labels = labels;
    state.charts.timeline.data.datasets[0].data = totalData;
    state.charts.timeline.data.datasets[1].data = anomalyData;
    state.charts.timeline.update("none");
}

function updateCharts(data) {
    if (!data) return;

    // ── Update syscall doughnut ──
    if (state.charts.syscall && data.syscall_counts) {
        const labels = Object.keys(data.syscall_counts);
        const values = Object.values(data.syscall_counts);

        // Dynamic colors for any number of syscalls
        const colors = [
            CONFIG.COLORS.cyan,
            CONFIG.COLORS.emerald,
            CONFIG.COLORS.amber,
            CONFIG.COLORS.purple,
            CONFIG.COLORS.pink,
            CONFIG.COLORS.blue,
            CONFIG.COLORS.teal,
        ];

        state.charts.syscall.data.labels = labels;
        state.charts.syscall.data.datasets[0].data = values;
        state.charts.syscall.data.datasets[0].backgroundColor =
            labels.map((_, i) => colors[i % colors.length]);
        state.charts.syscall.update("none");
    }

    // ── Update processes bar chart ──
    if (state.charts.processes && data.process_counts) {
        // Take top 10 processes
        const entries = Object.entries(data.process_counts).slice(0, 10);
        const labels = entries.map(([name]) => name);
        const values = entries.map(([, count]) => count);

        // Color suspicious processes differently
        const barColors = labels.map(name =>
            state.suspiciousProcesses.has(name)
                ? CONFIG.COLORS.rose
                : CONFIG.COLORS.cyan
        );

        state.charts.processes.data.labels = labels;
        state.charts.processes.data.datasets[0].data = values;
        state.charts.processes.data.datasets[0].backgroundColor = barColors;
        state.charts.processes.update("none");
    }
}

/**
 * Create an array of gradient colors for bar charts.
 */
function createGradientArray(ctx, count) {
    const colors = [];
    for (let i = 0; i < count; i++) {
        const hue = 190 + (i * 15);  // Cyan to purple range
        colors.push(`hsla(${hue}, 80%, 60%, 0.8)`);
    }
    return colors;
}

// ═══════════════════════════════════════════════════════════
// Rendering — AI Analysis Results
// ═══════════════════════════════════════════════════════════

function renderAnalysisResults(data) {
    const container = document.getElementById("analysis-results");

    if (!data || !data.results || data.results.length === 0) {
        container.innerHTML = `
            <div class="empty-state">
                <div class="empty-state-icon">🔍</div>
                <div class="empty-state-text">No results available</div>
                <div class="empty-state-sub">Ensure the backend has log data to analyze</div>
            </div>`;
        return;
    }

    // Summary bar
    const summaryHtml = `
        <div class="stats-bar" style="margin-bottom: 18px;">
            <div class="stat-card">
                <div class="stat-label">Processes Analyzed</div>
                <div class="stat-value accent">${data.total_processes}</div>
            </div>
            <div class="stat-card">
                <div class="stat-label">Normal</div>
                <div class="stat-value" style="color: var(--color-success);">${data.normal_count}</div>
            </div>
            <div class="stat-card danger">
                <div class="stat-label">Anomalies</div>
                <div class="stat-value danger">${data.anomaly_count}</div>
            </div>
            <div class="stat-card">
                <div class="stat-label">High Risk</div>
                <div class="stat-value danger">${data.summary?.risk_distribution?.high || 0}</div>
            </div>
        </div>`;

    // Anomaly cards
    const cardsHtml = data.results.map(r => {
        const cardClass = r.is_anomaly
            ? (r.risk_level === "high" ? "suspicious" : "warning")
            : "normal";

        const processClass = r.is_anomaly ? "flagged" : "";

        // Score visualization (normalize to 0-100%)
        const scorePercent = Math.min(100, Math.max(0, (1 - (r.anomaly_score + 0.5)) * 100));

        const blockButtonHtml = r.is_anomaly ? 
            `<button class="btn btn-danger btn-sm btn-block-process" style="margin-top: -4px;" onclick="blockProcess(${r.pid}, '${r.process_name}')" title="Terminate Process">🛑 Block</button>` : "";

        return `
            <div class="anomaly-card ${cardClass}">
                <div class="anomaly-header" style="display: flex; justify-content: space-between; align-items: start; margin-bottom: 8px;">
                    <div class="anomaly-process ${processClass}">${r.process_name}</div>
                    ${blockButtonHtml}
                </div>
                <div class="anomaly-meta">
                    <span>PID: ${r.pid}</span>
                    <span>Calls: ${r.entry_count}</span>
                    <span>Score: ${r.anomaly_score.toFixed(4)}</span>
                </div>
                <div class="anomaly-score-bar">
                    <div class="anomaly-score-fill ${r.risk_level}"
                         style="width: ${scorePercent}%"></div>
                </div>
                <span class="anomaly-risk ${r.risk_level}">${r.risk_level} risk</span>
            </div>`;
    }).join("");

    container.innerHTML = summaryHtml + `<div class="anomaly-grid">${cardsHtml}</div>`;
}

// ═══════════════════════════════════════════════════════════
// Filters
// ═══════════════════════════════════════════════════════════

function clearFilters() {
    document.getElementById("filter-pid").value = "";
    document.getElementById("filter-process").value = "";
    document.getElementById("filter-syscall").value = "";
    document.getElementById("filter-limit").value = "100";

    state.filters = { pid: null, syscall: null, process: null, limit: 100 };
    fetchLogs();
}

// ═══════════════════════════════════════════════════════════
// Status Indicator
// ═══════════════════════════════════════════════════════════

function updateStatus(status) {
    const badge = document.getElementById("status-badge");
    const dot = document.getElementById("status-dot");
    const text = document.getElementById("status-text");

    switch (status) {
        case "connected":
            dot.style.background = "var(--color-success)";
            badge.style.borderColor = "rgba(16, 185, 129, 0.3)";
            badge.style.background = "rgba(16, 185, 129, 0.15)";
            badge.style.color = "var(--color-success)";
            text.textContent = state.wsConnected ? "Live" : "Connected";
            break;

        case "disconnected":
            dot.style.background = "var(--color-warning)";
            badge.style.borderColor = "rgba(245, 158, 11, 0.3)";
            badge.style.background = "rgba(245, 158, 11, 0.15)";
            badge.style.color = "var(--color-warning)";
            text.textContent = "Reconnecting...";
            break;

        case "error":
            dot.style.background = "var(--color-accent)";
            badge.style.borderColor = "rgba(244, 63, 94, 0.3)";
            badge.style.background = "rgba(244, 63, 94, 0.15)";
            badge.style.color = "var(--color-accent)";
            text.textContent = "Offline";
            dot.style.animation = "none";
            break;
    }
}

// ═══════════════════════════════════════════════════════════
// Toast Notification System
// ═══════════════════════════════════════════════════════════

function showToast(type, title, message) {
    const container = document.getElementById("toast-container");

    // Limit maximum toasts to prevent screen clutter
    if (container.children.length >= 4) {
        container.firstChild.remove();
    }

    const icons = {
        info: "ℹ️",
        success: "✅",
        warning: "⚠️",
        danger: "🔴",
    };

    const toast = document.createElement("div");
    toast.className = `toast ${type}`;
    toast.innerHTML = `
        <span class="toast-icon">${icons[type] || "ℹ️"}</span>
        <div class="toast-content">
            <div class="toast-title">${title}</div>
            <div class="toast-message">${message}</div>
        </div>
        <button class="toast-close" title="Dismiss">&times;</button>
    `;

    // Dismiss on click
    toast.querySelector(".toast-close").addEventListener("click", () => {
        toast.style.opacity = "0";
        toast.style.transform = "translateX(40px)";
        setTimeout(() => toast.remove(), 200);
    });

    toast.addEventListener("click", (e) => {
        if (e.target.classList.contains("toast-close")) return;
        toast.style.opacity = "0";
        setTimeout(() => toast.remove(), 200);
    });

    container.appendChild(toast);

    // Auto-dismiss
    setTimeout(() => {
        if (toast.parentNode) {
            toast.style.opacity = "0";
            toast.style.transform = "translateX(40px)";
            setTimeout(() => toast.remove(), 200);
        }
    }, CONFIG.TOAST_DURATION);
}

// ═══════════════════════════════════════════════════════════
// Utility Functions
// ═══════════════════════════════════════════════════════════

/**
 * Format a Unix timestamp into a readable date/time string.
 */
function formatTimestamp(ts) {
    if (!ts) return "—";
    try {
        const date = new Date(ts * 1000);
        const hours = String(date.getHours()).padStart(2, "0");
        const mins = String(date.getMinutes()).padStart(2, "0");
        const secs = String(date.getSeconds()).padStart(2, "0");
        const ms = String(date.getMilliseconds()).padStart(3, "0");
        const month = String(date.getMonth() + 1).padStart(2, "0");
        const day = String(date.getDate()).padStart(2, "0");
        return `${month}/${day} ${hours}:${mins}:${secs}.${ms}`;
    } catch {
        return String(ts);
    }
}

/**
 * Format large numbers with commas.
 */
function formatNumber(n) {
    if (n === null || n === undefined) return "—";
    return Number(n).toLocaleString();
}
