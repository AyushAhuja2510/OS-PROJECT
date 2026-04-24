"""
log_reader.py — System Call Log Reader

Reads system call logs from either:
  - /proc/syscall_log (Linux kernel module)
  - CSV file (simulator or sample data)

Provides a unified interface for the backend to access log data.
"""

import csv
import os
import time
from typing import List, Dict, Optional


class LogReader:
    """
    Reads and parses system call logs from a CSV file or /proc interface.
    
    Attributes:
        log_file (str): Path to the CSV log file.
        proc_path (str): Path to /proc/syscall_log.
        _cache (list): Cached log entries.
        _last_read (float): Timestamp of last file read.
        _last_size (int): File size at last read (for change detection).
    """

    def __init__(self, log_file: str, proc_path: str = "/proc/syscall_log"):
        self.log_file = log_file
        self.proc_path = proc_path
        self._cache: List[Dict] = []
        self._last_read: float = 0
        self._last_size: int = 0

    def _get_source_path(self) -> str:
        """
        Determine which data source to use.
        Prefers /proc/syscall_log if available (kernel module loaded).
        Falls back to the CSV log file.
        """
        if os.path.exists(self.proc_path):
            return self.proc_path
        return self.log_file

    def _parse_csv_line(self, row: Dict) -> Optional[Dict]:
        """
        Parse a single CSV row into a structured log entry.
        
        Args:
            row: Dictionary from csv.DictReader with keys:
                 timestamp, pid, process_name, syscall_name
        
        Returns:
            Structured dict or None if parsing fails.
        """
        try:
            return {
                "timestamp": float(row["timestamp"]),
                "pid": int(row["pid"]),
                "process_name": row["process_name"].strip(),
                "syscall_name": row["syscall_name"].strip(),
            }
        except (ValueError, KeyError) as e:
            # Skip malformed rows silently
            return None

    def read_all(self) -> List[Dict]:
        """
        Read all log entries from the data source.
        Uses caching — only re-reads if the file has changed.
        
        Returns:
            List of log entry dictionaries.
        """
        source = self._get_source_path()

        # Check if file exists
        if not os.path.exists(source):
            return self._cache

        # Check if file has changed since last read
        try:
            current_size = os.path.getsize(source)
            current_mtime = os.path.getmtime(source)
        except OSError:
            return self._cache

        if current_size == self._last_size and current_mtime <= self._last_read:
            return self._cache

        # Re-read the file
        entries = []
        try:
            with open(source, "r", newline="", encoding="utf-8") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    entry = self._parse_csv_line(row)
                    if entry:
                        entries.append(entry)
        except (IOError, csv.Error) as e:
            print(f"[LogReader] Error reading {source}: {e}")
            return self._cache

        self._cache = entries
        self._last_size = current_size
        self._last_read = time.time()

        return self._cache

    def read_filtered(
        self,
        pid: Optional[int] = None,
        syscall: Optional[str] = None,
        process_name: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> List[Dict]:
        """
        Read logs with optional filters.
        
        Args:
            pid: Filter by process ID.
            syscall: Filter by system call name.
            process_name: Filter by process name.
            limit: Maximum number of entries to return.
        
        Returns:
            Filtered list of log entries.
        """
        entries = self.read_all()

        if pid is not None:
            entries = [e for e in entries if e["pid"] == pid]

        if syscall is not None:
            entries = [e for e in entries if e["syscall_name"] == syscall]

        if process_name is not None:
            entries = [
                e for e in entries
                if e["process_name"].lower() == process_name.lower()
            ]

        if limit is not None:
            entries = entries[-limit:]  # Return the most recent entries

        return entries

    def get_new_entries(self, since_count: int) -> List[Dict]:
        """
        Get entries added after a given count.
        Useful for WebSocket streaming of new entries.
        
        Args:
            since_count: Number of entries previously seen.
        
        Returns:
            List of new log entries.
        """
        all_entries = self.read_all()
        if len(all_entries) > since_count:
            return all_entries[since_count:]
        return []

    def get_stats(self) -> Dict:
        """
        Calculate statistics from current log data.
        
        Returns:
            Dictionary with:
              - total_entries: Total number of log entries
              - syscall_counts: Count per syscall type
              - process_counts: Count per process name
              - most_frequent_syscall: Name of the most common syscall
              - most_active_process: Name of the most active process
              - unique_pids: Number of unique PIDs
              - time_range: Dict with first and last timestamps
        """
        entries = self.read_all()

        if not entries:
            return {
                "total_entries": 0,
                "syscall_counts": {},
                "process_counts": {},
                "most_frequent_syscall": None,
                "most_active_process": None,
                "unique_pids": 0,
                "time_range": {"start": None, "end": None},
            }

        # Count syscalls
        syscall_counts: Dict[str, int] = {}
        process_counts: Dict[str, int] = {}
        pids = set()

        for entry in entries:
            sc = entry["syscall_name"]
            proc = entry["process_name"]
            syscall_counts[sc] = syscall_counts.get(sc, 0) + 1
            process_counts[proc] = process_counts.get(proc, 0) + 1
            pids.add(entry["pid"])

        # Find most frequent
        most_frequent_syscall = max(syscall_counts, key=syscall_counts.get)
        most_active_process = max(process_counts, key=process_counts.get)

        return {
            "total_entries": len(entries),
            "syscall_counts": dict(sorted(
                syscall_counts.items(), key=lambda x: x[1], reverse=True
            )),
            "process_counts": dict(sorted(
                process_counts.items(), key=lambda x: x[1], reverse=True
            )),
            "most_frequent_syscall": most_frequent_syscall,
            "most_active_process": most_active_process,
            "unique_pids": len(pids),
            "time_range": {
                "start": entries[0]["timestamp"],
                "end": entries[-1]["timestamp"],
            },
        }
