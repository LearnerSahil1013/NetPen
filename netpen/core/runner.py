import re
import shutil
import subprocess
import threading
import time

def progress_bar(percent, label):
    width = 24
    filled = int(width * percent / 100)
    bar = "#" * filled + "-" * (width - filled)
    print(f"\r    {label}: [{bar}] {percent:5.1f}%", end="", flush=True)

def run_nmap(arguments, target, timeout, label):
    if not shutil.which("nmap"):
        raise RuntimeError("Nmap is not installed.")
    command = ["nmap", *arguments, target]
    print(f"[*] {label}: {' '.join(command[:5])} ...")
    start = time.monotonic()
    proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
    latest = {"percent": 0.0}
    def read_stderr():
        for line in proc.stderr:
            match = re.search(r"About\s+([\d.]+)% done", line)
            if match:
                latest["percent"] = float(match.group(1))
                progress_bar(latest["percent"], label)
    reader = threading.Thread(target=read_stderr, daemon=True)
    reader.start()
    try:
        stdout = proc.stdout.read()
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise RuntimeError(f"{label} timed out after {timeout}s")
    finally:
        reader.join(timeout=2)
    elapsed = round(time.monotonic() - start, 1)
    if latest["percent"] < 100:
        progress_bar(100 if proc.returncode == 0 else latest["percent"], label)
    print(f"  ({elapsed}s)")
    if proc.returncode != 0:
        raise RuntimeError(f"{label} failed: {proc.stderr.read().strip()}")
    return stdout, {"tool":"nmap", "stage":label, "command":command, "returncode":proc.returncode, "elapsed_seconds":elapsed}

def run_tool(command, timeout=120, label=None, quiet=False):
    name = label or command[0]
    if not shutil.which(command[0]):
        if not quiet:
            print(f"    [-] {name}: tool not installed")
        return None, {"tool":command[0], "stage":name, "status":"not_installed", "command":command}
    start = time.monotonic()
    if not quiet:
        print(f"    [*] {name}: running")
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
        elapsed = round(time.monotonic() - start, 1)
        status = "completed" if result.returncode == 0 else "nonzero_exit"
        if not quiet:
            print(f"    [{'+' if result.returncode == 0 else '!'}] {name}: {status} ({elapsed}s)")
        return result, {"tool":command[0], "stage":name, "status":status, "returncode":result.returncode,
                        "elapsed_seconds":elapsed, "command":command,
                        "stdout":(result.stdout or "")[:16000], "stderr":(result.stderr or "")[:8000]}
    except subprocess.TimeoutExpired:
        print(f"    [!] {name}: timed out")
        return None, {"tool":command[0], "stage":name, "status":"timeout", "command":command}
