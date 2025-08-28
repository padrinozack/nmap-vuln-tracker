import argparse, sqlite3, os
from collections import defaultdict
from jinja2 import Environment, FileSystemLoader
from nmap_tracker.utils import timestamp, ensure_dir
def fetch_scan_ids(conn): return [r[0] for r in conn.execute("SELECT id FROM scans ORDER BY id DESC").fetchall()]
def load_scan(conn, scan_id):
    scan = conn.execute("SELECT id, started, nmap_cmd, target FROM scans WHERE id = ?", (scan_id,)).fetchone()
    hosts = conn.execute("SELECT id, address, hostname, status, os_family, os_gen FROM hosts WHERE scan_id = ?", (scan_id,)).fetchall()
    host_map = {}
    for h in hosts:
        hid = h[0]; host_map[hid] = {"id": hid, "address": h[1], "hostname": h[2], "status": h[3], "os_family": h[4], "os_gen": h[5], "ports": [], "vulns": []}
    ports = conn.execute("SELECT id, host_id, protocol, port, state, reason, service_name, product, version, cpe FROM ports WHERE host_id IN (SELECT id FROM hosts WHERE scan_id = ?)", (scan_id,)).fetchall()
    for p in ports:
        pid = p[0]; host_map[p[1]]["ports"].append({"id": pid, "protocol": p[2], "port": p[3], "state": p[4], "reason": p[5], "service_name": p[6], "product": p[7], "version": p[8], "cpe": p[9]})
    vulns = conn.execute("SELECT port_id, script_id, title, cvss, cve FROM vulns WHERE port_id IN (SELECT id FROM ports WHERE host_id IN (SELECT id FROM hosts WHERE scan_id = ?))", (scan_id,)).fetchall()
    port_to_host = {p["id"]: hid for hid, h in host_map.items() for p in h["ports"]}
    for v in vulns:
        port_id=v[0]; hid = port_to_host.get(port_id)
        if hid is None: continue
        host_map[hid]["vulns"].append({"port_id": port_id, "script_id": v[1], "title": v[2], "cvss": v[3], "cve": v[4]})
    return {"id": scan[0], "started": scan[1], "nmap_cmd": scan[2], "target": scan[3], "hosts": list(host_map.values())}
def index_hosts(scan): return {h["address"]: h for h in scan["hosts"]}
def key_port(p): return (p["protocol"], p["port"])
def diff_scans(old, new):
    old_hosts=index_hosts(old); new_hosts=index_hosts(new)
    old_addrs=set(old_hosts.keys()); new_addrs=set(new_hosts.keys())
    added_hosts=sorted(list(new_addrs-old_addrs)); removed_hosts=sorted(list(old_addrs-new_addrs)); common_hosts=sorted(list(old_addrs & new_addrs))
    per_host_changes=[]
    for addr in common_hosts:
        oh=old_hosts[addr]; nh=new_hosts[addr]
        oports={key_port(p): p for p in oh["ports"] if p["state"]=="open"}; nports={key_port(p): p for p in nh["ports"] if p["state"]=="open"}
        new_ports=sorted(list(set(nports.keys())-set(oports.keys()))); closed_ports=sorted(list(set(oports.keys())-set(nports.keys())))
        service_changes=[]
        for k in set(oports.keys()) & set(nports.keys()):
            op=oports[k]; np=nports[k]
            ov=(op.get("service_name"), op.get("product"), op.get("version")); nv=(np.get("service_name"), np.get("product"), np.get("version"))
            if ov!=nv: service_changes.append({"port": k, "from": ov, "to": nv})
        old_cves=set(v["cve"] for v in oh["vulns"] if v["cve"]); new_cves=set(v["cve"] for v in nh["vulns"] if v["cve"])
        added_cves=sorted(list(new_cves-old_cves)); removed_cves=sorted(list(old_cves-new_cves))
        if new_ports or closed_ports or service_changes or added_cves or removed_cves:
            per_host_changes.append({"address": addr, "hostname": nh.get("hostname") or "", "new_ports": new_ports, "closed_ports": closed_ports, "service_changes": service_changes, "added_cves": added_cves, "removed_cves": removed_cves})
    return {"added_hosts": added_hosts, "removed_hosts": removed_hosts, "changed_hosts": per_host_changes}
def render_reports(summary, old_scan, new_scan, out_dir):
    ensure_dir(out_dir)
    ts = timestamp(); md_path=os.path.join(out_dir, f"report-{ts}.md"); html_path=os.path.join(out_dir, f"report-{ts}.html")
    def port_tuple_to_str(t): return f"{t[0]}/{t[1]}"
    lines=[f"# Nmap Diff Report — {old_scan['started']} → {new_scan['started']}", "", "## Summary", f"- Added hosts: **{len(summary['added_hosts'])}**", f"- Removed hosts: **{len(summary['removed_hosts'])}**", f"- Hosts with changes: **{len(summary['changed_hosts'])}**", ""]
    if summary["added_hosts"]: lines.append("### New Hosts"); lines += [f"- {a}" for a in summary["added_hosts"]]; lines.append("")
    if summary["removed_hosts"]: lines.append("### Removed Hosts"); lines += [f"- {a}" for a in summary["removed_hosts"]]; lines.append("")
    for h in summary["changed_hosts"]:
        lines.append(f"### {h['address']} {('('+h['hostname']+')') if h['hostname'] else ''}")
        if h["new_ports"]: lines.append("- **New open ports:** " + ", ".join(port_tuple_to_str(t) for t in h["new_ports"]))
        if h["closed_ports"]: lines.append("- **Closed ports:** " + ", ".join(port_tuple_to_str(t) for t in h["closed_ports"]))
        if h["service_changes"]:
            lines.append("- **Service/version changes:**")
            for sc in h["service_changes"]: lines.append(f"  - {port_tuple_to_str(sc['port'])}: {sc['from']} → {sc['to']}")
        if h["added_cves"]: lines.append("- **New CVEs detected:** " + ", ".join(h["added_cves"]))
        if h["removed_cves"]: lines.append("- **Resolved/no-longer-detected CVEs:** " + ", ".join(h["removed_cves"]))
        lines.append("")
    with open(md_path,"w",encoding="utf-8") as f: f.write("\n".join(lines))
    env=Environment(loader=FileSystemLoader("templates")); html=env.get_template("report.html.j2").render(summary=summary, old_scan=old_scan, new_scan=new_scan, generated_at=ts)
    with open(html_path,"w",encoding="utf-8") as f: f.write(html)
    return md_path, html_path
def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--latest", action="store_true"); ap.add_argument("--old-id", type=int); ap.add_argument("--new-id", type=int); ap.add_argument("--db", default="nmap_tracker.db"); ap.add_argument("--out", default="reports"); args=ap.parse_args()
    conn=sqlite3.connect(args.db)
    if args.latest:
        ids=fetch_scan_ids(conn); 
        if len(ids)<2: raise SystemExit("Need at least two scans to diff. Run more scans first.")
        old_id, new_id = ids[1], ids[0]
    else:
        if not (args.old_id and args.new_id): raise SystemExit("Provide --latest or both --old-id and --new-id")
        old_id, new_id = args.old_id, args.new_id
    old_scan=load_scan(conn, old_id); new_scan=load_scan(conn, new_id)
    summary=diff_scans(old_scan, new_scan); md_path, html_path=render_reports(summary, old_scan, new_scan, args.out)
    print(f"[+] Wrote: {md_path}"); print(f"[+] Wrote: {html_path}")
if __name__ == "__main__": main()
