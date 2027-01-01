from core.runner import run_tool

def run_network_checks(target, services, timeout):
    findings=[]; runs=[]
    names={s["service"].lower() for s in services}
    ports={s["port"] for s in services}
    if "rpcbind" in names or 111 in ports:
        r,m=run_tool(["rpcinfo","-p",target],timeout=60,label="RPC program enumeration")
        runs.append(m)
        if r and r.stdout.strip():
            findings.append({"severity":"INFO","title":"RPC program enumeration","port":111,"category":"RPC evidence",
                "confidence":"Observed","evidence":r.stdout.strip()[:5000],
                "recommendation":"Identify required RPC programs and restrict rpcbind access to trusted networks."})
    if "nfs" in names or 2049 in ports:
        r,m=run_tool(["showmount","-e",target],timeout=60,label="NFS export enumeration")
        runs.append(m)
        if r:
            out=(r.stdout+"\n"+r.stderr).strip()
            sev="MEDIUM" if "/" in r.stdout and "Export list" in r.stdout else "INFO"
            findings.append({"severity":sev,"title":"NFS export enumeration result","port":2049,"category":"NFS evidence",
                "confidence":"Observed; client access and write permissions require separate validation","evidence":out[:4000],
                "recommendation":"Restrict export client ranges, review write access and root-squash settings, and remove unnecessary exports."})
    if "https" in names or 443 in ports or any("ssl" in s["version"].lower() for s in services):
        tls_ports=[s["port"] for s in services if s["service"].lower()=="https" or "ssl" in s["version"].lower() or s["port"] in (443,8443)]
        for p in sorted(set(tls_ports)):
            r,m=run_tool(["sslscan","--no-colour",f"{target}:{p}"],timeout=90,label=f"sslscan TCP/{p}")
            runs.append(m)
            if r and r.stdout.strip():
                findings.append({"severity":"INFO","title":"TLS configuration assessment output","port":p,"category":"TLS evidence",
                    "confidence":"Requires review against current TLS policy","evidence":r.stdout.strip()[:6000],
                    "recommendation":"Review protocol versions, cipher suites, certificate validity and key strength; disable obsolete configurations."})
    return findings,runs
