import os, datetime, re
def timestamp() -> str:
    return datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
def ensure_dir(path: str) -> None:
    os.makedirs(path, exist_ok=True)
def find_nmap(explicit_path=None) -> str:
    return explicit_path or "nmap"
def extract_cves(text: str):
    if not text: return []
    return sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", text, flags=re.IGNORECASE)))
