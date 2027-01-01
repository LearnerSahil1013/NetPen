from core.runner import run_tool

def run_web_checks(target, services, timeout):
    findings=[]; runs=[]
    web=[s for s in services if s["service"].lower() in ("http","https","http-proxy") or s["port"] in (80,443,8000,8080,8180,8443)]
    for s in web:
        scheme="https" if s["service"].lower()=="https" or "ssl" in s["version"].lower() else "http"
        url=f"{scheme}://{target}:{s['port']}/"
        r,meta=run_tool(["whatweb","--color=never",url],timeout=min(timeout,90),label=f"WhatWeb TCP/{s['port']}")
        runs.append(meta)
        if r and r.stdout.strip():
            findings.append({"severity":"INFO","title":"Web technology fingerprint collected","port":s["port"],
                "category":"Web enumeration","confidence":"Observed","evidence":r.stdout.strip()[:3000],
                "recommendation":"Review identified technologies and verify their versions against vendor security advisories."})
        r,meta=run_tool(["nikto","-host",url,"-nointeractive","-maxtime",f"{min(timeout,180)}s"],timeout=min(timeout+20,220),label=f"Nikto TCP/{s['port']}")
        runs.append(meta)
        if r and (r.stdout.strip() or r.stderr.strip()):
            findings.append({"severity":"INFO","title":"Nikto web assessment output","port":s["port"],
                "category":"Web assessment evidence","confidence":"Requires analyst review","evidence":(r.stdout+"\n"+r.stderr).strip()[:6000],
                "recommendation":"Review each Nikto item; validate findings manually before treating them as vulnerabilities."})
    return findings,runs
