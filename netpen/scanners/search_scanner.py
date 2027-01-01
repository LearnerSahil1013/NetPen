import json
import re
from core.runner import run_tool


def _search_query(service):
    """Build a compact product/version query, avoiding OS and banner noise."""
    raw = (service.get("version") or "").strip()
    if not raw or raw.lower() == "not identified":
        return None
    # Avoid misleading broad lookups for protocol labels or scan messages, not product versions.
    if raw.lower().startswith(("vnc protocol", "access denied", "unknown", "not identified")):
        return None
    # Keep product name and the first version-like token; drop distro, protocol and path suffixes.
    raw = re.split(r"\s+\(|;|\bprotocol\b|\bpath\b", raw, maxsplit=1, flags=re.I)[0]
    tokens = raw.split()
    if not tokens:
        return None
    if len(tokens) >= 2 and re.search(r"\d", tokens[1]):
        return " ".join(tokens[:2])
    return " ".join(tokens[:3])


def _extract_matches(payload):
    if not isinstance(payload, dict):
        return []
    matches = []
    for key in ("RESULTS_EXPLOIT", "RESULTS_SHELLCODE", "RESULTS_PAPER"):
        entries = payload.get(key, []) or []
        for item in entries:
            matches.append({
                "title": item.get("Title", "Untitled result"),
                "path": item.get("Path", ""),
                "type": item.get("Type", key.replace("RESULTS_", "").lower()),
                "platform": item.get("Platform", "Unknown")
            })
    return matches


def run_searchsploit(services, timeout):
    findings, runs, seen = [], [], set()
    print("    SearchSploit checks use the local Exploit-DB index; matches are research leads only.")
    for service in services:
        query = _search_query(service)
        if not query or query.lower() in seen:
            continue
        seen.add(query.lower())
        result, meta = run_tool(
            ["searchsploit", "--json", query], timeout=min(timeout, 45),
            label=f"SearchSploit: {query}", quiet=True
        )
        port = service.get("port")
        if result is None:
            status = meta.get("status", "search_error")
            print(f"    [!] SearchSploit {query}: {status}")
            meta["search_status"] = status
            runs.append(meta)
            continue

        raw = (result.stdout or "").strip()
        matches = []
        parse_error = None
        payload = None
        if raw:
            try:
                payload = json.loads(raw)
                matches = _extract_matches(payload)
            except (json.JSONDecodeError, TypeError):
                parse_error = "SearchSploit did not return valid JSON."

        if matches:
            print(f"    [+] SearchSploit {query}: {len(matches)} matching reference(s)")
            meta["search_status"] = "match_found"
            meta["matches"] = matches
            evidence = "\n".join(
                f"- {m['title']} | {m['type']} | {m['platform']} | {m['path']}" for m in matches[:20]
            )
            findings.append({
                "severity": "INFO", "status": "POTENTIAL", "title": "Exploit-DB references require verification",
                "port": port, "category": "Vulnerability research",
                "confidence": "Potential research match; target vulnerability not confirmed",
                "evidence": f"Query: {query}\n{evidence}",
                "next_step": "Compare the exact installed product and release with each reference's affected-version range, platform and prerequisites; then validate safely in the authorized lab.",
                "recommendation": "Do not run an exploit based only on a title match. Confirm applicability and use a non-destructive verification where possible."
            })
        elif parse_error:
            print(f"    [!] SearchSploit {query}: search output could not be parsed")
            meta["search_status"] = "search_error"
            meta["search_error"] = parse_error
        elif isinstance(payload, dict):
            print(f"    [-] SearchSploit {query}: no matching entries")
            meta["search_status"] = "no_match"
        else:
            print(f"    [!] SearchSploit {query}: command error (exit {result.returncode})")
            meta["search_status"] = "search_error"
            meta["search_error"] = (result.stderr or raw or "Unknown SearchSploit error")[:1000]
        runs.append(meta)
    return findings, runs
