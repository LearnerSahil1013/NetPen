from core.runner import run_tool

def run_smb_checks(target, services, timeout):
    findings=[]; runs=[]
    ports=sorted({s["port"] for s in services if s["service"].lower() in ("netbios-ssn","microsoft-ds","smb") or s["port"] in (139,445)})
    if not ports: return findings,runs
    r,m=run_tool(["enum4linux-ng","-A",target],timeout=min(timeout,180),label="enum4linux-ng")
    runs.append(m)
    if r and (r.stdout or r.stderr):
        findings.append({"severity":"INFO","title":"SMB enumeration output","port":ports[0],"category":"SMB evidence",
            "confidence":"Requires analyst review","evidence":(r.stdout+"\n"+r.stderr).strip()[:7000],
            "recommendation":"Review discovered shares, users, domain details and access permissions; validate access using approved credentials."})
    r,m=run_tool(["smbclient","-L",f"//{target}/","-N"],timeout=min(timeout,60),label="smbclient anonymous share listing")
    runs.append(m)
    if r:
        output=(r.stdout+"\n"+r.stderr).strip()
        if "Sharename" in output or "Disk" in output:
            findings.append({"severity":"MEDIUM","title":"SMB share listing available without credentials","port":ports[0],
                "category":"Access control","confidence":"Observed; share contents and permissions not established",
                "evidence":output[:4000],"recommendation":"Review guest/anonymous access and restrict each share to the minimum required identities."})
    return findings,runs
