import xml.etree.ElementTree as ET
from nmap_tracker.utils import extract_cves
def parse_nmap_xml(xml_path: str):
    root = ET.parse(xml_path).getroot()
    args = root.attrib.get("args",""); startstr = root.attrib.get("startstr","")
    target = args.split()[-1] if args else ""
    hosts_out = []
    for h in root.findall("host"):
        status = h.find("status"); state = status.attrib.get("state") if status is not None else ""
        addr_el = h.find("address"); address = addr_el.attrib.get("addr") if addr_el is not None else ""
        hostname = ""
        hnames = h.find("hostnames")
        if hnames is not None:
            hn = hnames.find("hostname")
            if hn is not None: hostname = hn.attrib.get("name","")
        os_family=os_gen=""
        os_el = h.find("os")
        if os_el is not None:
            osclass = os_el.find("osclass")
            if osclass is not None:
                os_family = osclass.attrib.get("osfamily",""); os_gen = osclass.attrib.get("osgen","")
        ports_out=[]
        ports = h.find("ports")
        if ports is not None:
            for p in ports.findall("port"):
                proto = p.attrib.get("protocol",""); portid = int(p.attrib.get("portid","0"))
                state_el = p.find("state"); pstate = state_el.attrib.get("state") if state_el is not None else ""
                reason = state_el.attrib.get("reason") if state_el is not None else ""
                service = p.find("service")
                s_name = service.attrib.get("name") if service is not None else ""
                product = service.attrib.get("product") if service is not None else ""
                version = service.attrib.get("version") if service is not None else ""
                cpe_el = service.find("cpe") if service is not None else None
                cpe = cpe_el.text if cpe_el is not None else ""
                scripts_out=[]
                for sc in p.findall("script"):
                    sc_id = sc.attrib.get("id",""); sc_out = sc.attrib.get("output","")
                    title = sc_out.splitlines()[0][:120] if sc_out else ""
                    cves = extract_cves(sc_out)
                    scripts_out.append({"id": sc_id, "title": title, "output": sc_out, "cves": cves})
                ports_out.append({"protocol": proto, "port": portid, "state": pstate, "reason": reason, "service_name": s_name, "product": product, "version": version, "cpe": cpe, "scripts": scripts_out})
        hosts_out.append({"address": address, "hostname": hostname, "status": state, "os_family": os_family, "os_gen": os_gen, "ports": ports_out})
    return {"started": startstr, "args": args, "target": target, "hosts": hosts_out}
