import argparse, subprocess, shlex, os, sys, yaml
from nmap_tracker.utils import timestamp, ensure_dir, find_nmap
from nmap_tracker.db import connect, init_db, insert
from parse_xml import parse_nmap_xml
def run_nmap(nmap_bin: str, profile_flags: str, targets, out_dir: str) -> str:
    ensure_dir(out_dir); ts = timestamp(); out_xml = os.path.join(out_dir, f"scan-{ts}.xml")
    cmd = f'{shlex.quote(nmap_bin)} {profile_flags} -oX {shlex.quote(out_xml)} {" ".join(shlex.quote(t) for t in targets)}'
    print(f"[+] Running: {cmd}")
    completed = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if completed.returncode != 0:
        print(completed.stdout); print(completed.stderr, file=sys.stderr); raise SystemExit(f"Nmap failed with exit code {completed.returncode}")
    print(f"[+] XML saved: {out_xml}"); return out_xml
def ingest_xml(db_path: str, xml_path: str) -> int:
    data = parse_nmap_xml(xml_path); conn = connect(db_path); init_db(conn)
    scan_id = insert(conn, "INSERT INTO scans(started, nmap_cmd, target) VALUES (?, ?, ?)", (data["started"], data["args"], data["target"]))
    for h in data["hosts"]:
        host_id = insert(conn, "INSERT INTO hosts(scan_id, address, hostname, status, os_family, os_gen) VALUES (?, ?, ?, ?, ?, ?)", (scan_id, h["address"], h["hostname"], h["status"], h["os_family"], h["os_gen"]))
        for p in h["ports"]:
            port_id = insert(conn, "INSERT INTO ports(host_id, protocol, port, state, reason, service_name, product, version, cpe) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (host_id, p["protocol"], p["port"], p["state"], p["reason"], p["service_name"], p["product"], p["version"], p["cpe"]))
            for sc in p["scripts"]:
                cvs = sc.get("cves") or []
                if cvs:
                    for cve in cvs:
                        insert(conn, "INSERT INTO vulns(port_id, script_id, title, cvss, cve, output) VALUES (?, ?, ?, ?, ?, ?)", (port_id, sc["id"], sc["title"], None, cve, sc["output"]))
                else:
                    insert(conn, "INSERT INTO vulns(port_id, script_id, title, cvss, cve, output) VALUES (?, ?, ?, ?, ?, ?)", (port_id, sc["id"], sc["title"], None, None, sc["output"]))
    conn.close(); print(f"[+] Ingested into DB (scan_id={scan_id})"); return scan_id
def main():
    ap = argparse.ArgumentParser(description="Run Nmap scan and ingest into SQLite")
    ap.add_argument("-c", "--config", required=True)
    ap.add_argument("-p", "--profile", required=True)
    args = ap.parse_args()
    with open(args.config, "r", encoding="utf-8") as f:
        cfg = yaml.safe_load(f)
    nmap_bin = find_nmap(cfg.get("nmap_path") or None)
    db_path = cfg.get("db_path", "nmap_tracker.db"); out_dir = cfg.get("output_dir", "scans")
    targets = cfg.get("targets", []); profile_flags = cfg.get("scan_profiles", {}).get(args.profile)
    if not profile_flags: raise SystemExit(f"Unknown profile '{args.profile}'. Define it under scan_profiles in config.yml.")
    xml_path = run_nmap(nmap_bin, profile_flags, targets, out_dir); ingest_xml(db_path, xml_path)
if __name__ == "__main__": main()
