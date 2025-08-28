from pathlib import Path
import xml.etree.ElementTree as ET
import pandas as pd
import sys, json

def parse_xml(x):
    tree = ET.parse(x)
    root = tree.getroot()
    rows = []
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue
        addr_el = host.find("address")
        ip = addr_el.get("addr") if addr_el is not None else ""
        hn = ""
        hn_el = host.find("hostnames")
        if hn_el is not None:
            h = hn_el.find("hostname")
            if h is not None:
                hn = h.get("name","")
        ports = host.find("ports")
        if ports is None:
            continue
        for p in ports.findall("port"):
            portid = p.get("portid")
            proto  = p.get("protocol")
            state_el = p.find("state")
            pstate = state_el.get("state") if state_el is not None else ""
            serv_el = p.find("service")
            svc = serv_el.get("name","") if serv_el is not None else ""
            prod= serv_el.get("product","") if serv_el is not None else ""
            ver = serv_el.get("version","") if serv_el is not None else ""
            extra=serv_el.get("extrainfo","") if serv_el is not None else ""
            scripts = []
            for s in p.findall("script"):
                sid = s.get("id","")
                sout = s.get("output","")
                scripts.append({"id": sid, "output": sout})

            rows.append({
                "ip": ip, "hostname": hn, "port": int(portid), "proto": proto,
                "state": pstate, "service": svc, "product": prod,
                "version": ver, "extrainfo": extra, "scripts": scripts
            })
    return rows

def main(xml_path):
    rows = parse_xml(xml_path)
    outdir = Path(__file__).resolve().parents[1] / "reports"
    outdir.mkdir(parents=True, exist_ok=True)
    base = Path(xml_path).stem
    df = pd.DataFrame(rows)
    if "scripts" in df.columns:
        df["scripts"] = df["scripts"].apply(json.dumps)
    csv_path = outdir / f"{base}.csv"
    json_path = outdir / f"{base}.json"
    df.to_csv(csv_path, index=False)
    Path(json_path).write_text(json.dumps(rows, indent=2), encoding="utf-8")
    print(f"[+] Wrote {csv_path}")
    print(f"[+] Wrote {json_path}")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python scripts/parse_nmap.py scans/scan-YYYYMMDD-HHMMSS.xml")
        sys.exit(1)
    main(sys.argv[1])
