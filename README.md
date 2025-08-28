# Nmap Vulnerability Tracker with Diff Reports

A resume‑ready project that:
- runs **Nmap** scans on authorized targets,
- parses the XML output into **SQLite**,
- generates **diff reports** (new/closed ports, service changes, vuln deltas),
- exports **Markdown + HTML** reports you can push to GitHub.

> ⚠️ Only scan systems you own or are explicitly authorized to test.

---

## Quick Start

### 0) Prereqs
- **Nmap** installed and on PATH (Windows: `C:\Program Files (x86)\Nmap\nmap.exe`).
- **Python 3.10+** and **Git** installed.

### 1) Create & activate a virtualenv
```bash
python -m venv .venv
# Windows
.\.venv\Scripts\activate
# macOS/Linux
source .venv/bin/activate
```

### 2) Install Python deps
```bash
pip install -r requirements.txt
```

### 3) Configure targets
Copy `config.example.yml` → `config.yml` and edit the `targets` and `scan_profile` you want to use.

### 4) Run a scan
```bash
python run_scan.py -c config.yml -p quick
```

This will:
- run Nmap with the chosen profile,
- save XML to `./scans/scan-YYYYmmdd-HHMMSS.xml`,
- ingest into `./nmap_tracker.db`.

### 5) Generate a diff report (latest two scans)
```bash
python diff_reports.py --latest
```
Outputs to `./reports/report-YYYYmmdd-HHMMSS.{md,html}`.

Open the HTML report in your browser.

### 6) Commit and push
```bash
git init
git add .
git commit -m "Initial nmap vuln tracker"
git branch -M main
# create a repo on GitHub first, then:
git remote add origin <your_repo_url>
git push -u origin main
```

---

## Scan Profiles
- `quick`: `-sV -T4 --top-ports 1000 --script=vuln`
- `full-tcp`: `-sV -T4 -p- --script=vuln`
- `udp-top`: `-sU -T4 --top-ports 200`

> The `--script=vuln` bundle looks for common issues locally (no internet required). For more CVE depth, you can later experiment with `vulners` NSE (requires internet).

---

## Scheduling (optional)

### Windows Task Scheduler
Create a task that runs (adjust paths as needed):
```
C:\Path\to\python.exe C:\Path\to\run_scan.py -c C:\Path\to\config.yml -p quick
```

### Linux/macOS cron
```
0 2 * * * /usr/bin/python3 /path/run_scan.py -c /path/config.yml -p quick >> /path/scan.log 2>&1
```

---

## What to Put on Your Resume
- Built an **automated network reconnaissance** and **vulnerability tracking** tool using Nmap + Python.
- Implemented a **SQLite** datastore and **diff reporting** for asset/port/service drift.
- Produced **HTML/Markdown reports** with new/closed ports and vulnerability changes across scans.
- Emphasized **secure, authorized scanning** and reproducible pipelines.

---

## Safety
Only scan hosts you **own or are authorized** to test. Respect local laws and organizational policies.
