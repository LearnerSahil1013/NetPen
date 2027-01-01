from core.runner import run_nmap

SERVICE_SCRIPTS = {
    "ftp":["ftp-anon","ftp-syst"],
    "ssh":["ssh2-enum-algos"],
    "smb":["smb-protocols","smb-security-mode","smb-enum-shares"],
    "http":["http-title","http-methods","http-headers"],
    "https":["http-title","http-methods","http-headers","ssl-enum-ciphers"],
    "dns":["dns-recursion"],
    "nfs":["nfs-showmount"],
}

def norm(s):
    n=s["service"].lower()
    if n in ("netbios-ssn","microsoft-ds") or s["port"] in (139,445): return "smb"
    if n=="domain": return "dns"
    if n=="http" and "ssl" in s["version"].lower(): return "https"
    return n

def basic_service_findings(services):
    out=[]
    for s in services:
        service=norm(s); p=s["port"]; v=s["version"]
        if service in ("ftp","telnet","rlogin","rsh","vnc","nfs","smb","mysql","java-rmi","ajp13","irc","smtp","dns","distccd","drb"):
            severity = "MEDIUM"
            if service in ("telnet","rlogin","rsh","distccd"): severity="HIGH"
            out.append({"severity":severity,"title":f"{service.upper()} service exposed",
                "port":p,"category":"Service exposure","confidence":"Exposure observed; security impact not yet established",
                "evidence":f"Detected {service}: {v}",
                "next_step":"Identify the service owner and purpose; inspect its configuration, authentication and network access controls, then test only the relevant weakness hypotheses.",
                "recommendation":"Disable the service if unnecessary. Otherwise restrict it to trusted hosts and maintain a supported, patched configuration."})
        if service=="ftp" and "vsftpd 2.3.4" in v.lower():
            out.append({"severity":"HIGH","title":"vsftpd 2.3.4 historical vulnerable-version candidate","port":p,
                "category":"Version candidate","confidence":"Version banner match; not confirmed",
                "evidence":v,"recommendation":"Verify package provenance and applicable advisory; replace the obsolete release with a supported trusted package."})
    return out

def run_service_nse(target, services, timeout, include_vuln=False):
    findings=[]; runs=[]
    groups={}
    for s in services:
        key=norm(s)
        scripts=SERVICE_SCRIPTS.get(key,[])
        if scripts: groups.setdefault(tuple(scripts),[]).append(s)
    for scripts, items in groups.items():
        ports=",".join(str(x["port"]) for x in items)
        selected=list(scripts)
        if include_vuln: selected.append("vuln")
        xml,run=run_nmap(["-n","-Pn","-sV","-p",ports,"--script",",".join(selected),"-oX","-"],target,timeout,f"{norm(items[0])} NSE")
        runs.append(run)
        from core.nmap_parser import parse_nmap_xml
        parsed=parse_nmap_xml(xml)
        for result in parsed:
            original=next((x for x in services if x["port"]==result["port"]),None)
            if original: original["scripts"].extend(result["scripts"])
            for sc in result["scripts"]:
                out=sc["output"]; sid=sc["id"]
                if sid=="ftp-anon" and "Anonymous FTP login allowed" in out:
                    findings.append({"severity":"HIGH","title":"Anonymous FTP login permitted","port":result["port"],
                        "category":"Access control","confidence":"Confirmed by FTP authentication check","evidence":out,
                        "recommendation":"Disable anonymous login unless explicitly required; restrict read/write access."})
                if sid=="smb-protocols" and "NT LM 0.12" in out:
                    findings.append({"severity":"HIGH","title":"SMBv1 protocol appears enabled","port":result["port"],
                        "category":"Legacy protocol","confidence":"Observed in protocol enumeration","evidence":out,
                        "recommendation":"Disable SMBv1 and use supported SMB dialects."})
                if sid=="smb-security-mode" and "message_signing: disabled" in out.lower():
                    findings.append({"severity":"MEDIUM","title":"SMB signing reported disabled","port":result["port"],
                        "category":"SMB configuration","confidence":"Observed in NSE output","evidence":out,
                        "recommendation":"Require SMB signing where supported and validate compatibility."})
                if sid=="http-methods" and "Potentially risky methods" in out:
                    findings.append({"severity":"MEDIUM","title":"Potentially risky HTTP methods advertised","port":result["port"],
                        "category":"HTTP configuration","confidence":"Potential; verify application behaviour","evidence":out,
                        "recommendation":"Review and disable methods not required by the application."})
    return findings,runs
