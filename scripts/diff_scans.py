from pathlib import Path
import xml.etree.ElementTree as ET
from jinja2 import Template
import sys

def load_scan(path):
    root = ET.parse(path).getroot()
    items = {}
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue
        addr_el = host.find("address")
        if addr_el is None: 
            continue
        ip = addr_el.get("addr","")
        ports = host.find("ports")
        if ports is None: 
            continue
        for p in ports.findall("port"):
            portid = int(p.get("portid"))
            proto  = p.get("protocol")
            key = (ip, proto, portid)
            serv_el = p.find("service")
            svc = serv_el.get("name","") if serv_el is not None else ""
            prod= serv_el.get("product","") if serv_el is not None else ""
            ver = serv_el.get("version","") if serv_el is not None else ""
            state_el = p.find("state")
            pstate = state_el.get("state") if state_el is not None else ""
            items[key] = {"state": pstate, "service": svc, "product": prod, "version": ver}
    return items

def diff(a, b):
    added   = [k for k in b if k not in a]
    removed = [k for k in a if k not in b]
    changed = [k for k in a if k in b and (a[k]["state"],a[k]["service"],a[k]["product"],a[k]["version"]) != (b[k]["state"],b[k]["service"],b[k]["product"],b[k]["version"])]
    return added, removed, changed

HTML_TMPL = Template("""
<!doctype html><html><head><meta charset="utf-8"><title>Nmap Diff</title>
<style>body{font-family:system-ui,Arial;margin:24px} h2{margin-top:24px}
table{border-collapse:collapse;width:100%} th,td{border:1px solid #ddd;padding:8px}
tr:nth-child(even){background:#f7f7f7}</style></head><body>
<h1>Nmap Diff Report</h1>
<p><b>Old:</b> {{old}} &nbsp;|&nbsp; <b>New:</b> {{new}}</p>

<h2>New/Open Ports</h2>
<table><tr><th>IP</th><th>Proto</th><th>Port</th><th>Service</th><th>Product/Version</th></tr>
{% for k in added %}{% set v = new_map[k] %}
<tr><td>{{k[0]}}</td><td>{{k[1]}}</td><td>{{k[2]}}</td><td>{{v.service}}</td><td>{{v.product}} {{v.version}}</td></tr>
{% endfor %}</table>

<h2>Closed/Missing Ports</h2>
<table><tr><th>IP</th><th>Proto</th><th>Port</th><th>Prev Service</th><th>Prev Product/Version</th></tr>
{% for k in removed %}{% set v = old_map[k] %}
<tr><td>{{k[0]}}</td><td>{{k[1]}}</td><td>{{k[2]}}</td><td>{{v.service}}</td><td>{{v.product}} {{v.version}}</td></tr>
{% endfor %}</table>

<h2>Changed Services/Versions/States</h2>
<table><tr><th>IP</th><th>Proto</th><th>Port</th><th>Old</th><th>New</th></tr>
{% for k in changed %}
<tr>
<td>{{k[0]}}</td><td>{{k[1]}}</td><td>{{k[2]}}</td>
<td>{{old_map[k].state}} {{old_map[k].service}} {{old_map[k].product}} {{old_map[k].version}}</td>
<td>{{new_map[k].state}} {{new_map[k].service}} {{new_map[k].product}} {{new_map[k].version}}</td>
</tr>
{% endfor %}</table>
</body></html>
""")

def main(old_xml, new_xml):
    old = load_scan(old_xml); new = load_scan(new_xml)
    added, removed, changed = diff(old, new)
    reports = Path(__file__).resolve().parents[1] / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    oldb = Path(old_xml).stem; newb = Path(new_xml).stem
    html = HTML_TMPL.render(old=oldb, new=newb, added=added, removed=removed, changed=changed,
                            old_map=old, new_map=new)
    out = reports / f"diff-{oldb}-vs-{newb}.html"
    out.write_text(html, encoding="utf-8")
    print(f"[+] Wrote {out}")

if __name__ == "__main__":
    if len(sys.argv) != 2 and len(sys.argv) != 3:
        print("Usage: python scripts/diff_scans.py scans/old.xml scans/new.xml")
        sys.exit(1)
    main(sys.argv[1], sys.argv[2])
