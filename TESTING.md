# NetPen v3.2 — Testing Report

## Test environment

- Project: NetPen v3.2
- Runtime used for development checks: Python 3
- Intended operating environment: Kali Linux
- Test type: static checks and local report-generation smoke tests

## Test results

| Test | Result | Notes |
|---|---|---|
| Python compilation | PASS | `python3 -m compileall -q .` completed without syntax errors. |
| CLI help | PASS | `python3 netsecure.py --help` displayed the target argument and supported options. |
| Finding status classification | PASS | Smoke tests checked that explicit confirmed evidence is classified as `CONFIRMED`, while phrases such as `not confirmed` remain `POTENTIAL`. |
| HTML report generation | PASS | A local smoke test checked that the report included the assessment abstract, severity information, and filter attributes. |
| SearchSploit status handling | PASS | SearchSploit matches are treated as research references / potential leads, not confirmation of target exploitability. |

## Live scan validation

A complete live scan was **not performed as part of these development checks**. Run NetPen against an isolated lab target that you are authorized to test and review the generated reports before relying on the results.

## Known limitations

- A service/version match or SearchSploit result does not prove that a vulnerability is present or exploitable.
- Some external tools may time out, be unavailable, or return incomplete results.
- Findings require manual validation and interpretation.
- Results depend on the target configuration, network conditions, installed tool versions, and scan options.

## Reproduce the development checks

From the `netpen/` directory:

```bash
python3 -m compileall -q .
python3 netsecure.py --help
```

For authorized lab testing, use a target IP from your isolated lab:

```bash
python3 netsecure.py <LAB_TARGET_IP>
```

To also generate HTML:

```bash
python3 netsecure.py <LAB_TARGET_IP> --html
```
