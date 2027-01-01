import xml.etree.ElementTree as ET

def parse_nmap_xml(xml_text):
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise RuntimeError(f"Invalid Nmap XML: {exc}") from exc
    services = []
    for host in root.findall("host"):
        os_matches = []
        for match in host.findall("./os/osmatch"):
            os_matches.append({"name":match.get("name"), "accuracy":match.get("accuracy")})
        for port_node in host.findall(".//port"):
            state = port_node.find("state")
            if state is None or state.get("state") != "open":
                continue
            sn = port_node.find("service")
            name = sn.get("name","unknown") if sn is not None else "unknown"
            product = sn.get("product","") if sn is not None else ""
            version = sn.get("version","") if sn is not None else ""
            extra = sn.get("extrainfo","") if sn is not None else ""
            tunnel = sn.get("tunnel","") if sn is not None else ""
            text = " ".join(x for x in (product,version,extra) if x).strip() or "Not identified"
            if tunnel: text += f" ({tunnel})"
            scripts = [{"id":s.get("id","unknown"),"output":s.get("output","")} for s in port_node.findall("script")]
            services.append({"port":int(port_node.get("portid")),"protocol":port_node.get("protocol","tcp"),
                             "service":name,"version":text,"scripts":scripts,"os_scan":os_matches})
    return sorted(services,key=lambda x:(x["protocol"],x["port"]))
