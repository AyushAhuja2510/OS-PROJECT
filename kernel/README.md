# Kernel Module — System Call Logger

## Prerequisites

- Linux system (Ubuntu 20.04+ recommended)
- Kernel headers installed:
  ```bash
  sudo apt update
  sudo apt install linux-headers-$(uname -r) build-essential
  ```

## Build

```bash
cd kernel/
make
```

This produces `syscall_logger.ko`.

## Load Module

```bash
sudo insmod syscall_logger.ko
```

Or use the Makefile shortcut:
```bash
make install
```

## View Logs

```bash
cat /proc/syscall_log
```

Output format (CSV):
```
timestamp,pid,process_name,syscall_name
1713600000.123456789,1234,bash,open
```

## Copy Logs for Backend

```bash
# Copy current logs to a CSV file for the backend to read
cat /proc/syscall_log > ../sample_data/syscall_logs.csv
```

## Unload Module

```bash
sudo rmmod syscall_logger
```

Or:
```bash
make uninstall
```

## Troubleshooting

- **"Invalid module format"**: Rebuild with `make clean && make`
- **kprobe registration fails**: Check `dmesg` for details. Some kernels disable kprobes — enable with:
  ```bash
  echo 1 | sudo tee /proc/sys/debug/kprobes-optimization
  ```
- **Permission denied**: You must run `insmod`/`rmmod` as root (sudo)

## Security Note

This module intercepts system calls at the kernel level. Only load it on development/test systems.
