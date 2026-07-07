#!/usr/bin/env python3
"""
Project 04 – CIS Benchmark Auditor
Supports Linux (local) and Windows (remote via WinRM).
Generates an HTML report with compliance results.
"""

import os
import sys
import json
import subprocess
import platform
import re
from datetime import datetime
import jinja2

# ---------- CONFIG ----------
LINUX_CONTROLS_FILE = "cis_controls_linux.json"
WINDOWS_CONTROLS_FILE = "cis_controls_windows.json"
OUTPUT_REPORT = "cis_report.html"

# ---------- DETECT OS ----------
def detect_os():
    os_name = platform.system()
    if os_name == "Linux":
        return "linux"
    elif os_name == "Windows":
        return "windows"
    else:
        return "unknown"

# ---------- LINUX CHECKS ----------
def run_linux_check(control):
    """
    Execute a Linux CIS control check.
    Control definition: {"id": "1.1.1", "desc": "...", "command": "auditctl -l", "expected": "..."}
    """
    cmd = control.get("command")
    expected = control.get("expected")
    try:
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10)
        output = result.stdout.strip() + result.stderr.strip()
        passed = expected in output if expected else (result.returncode == 0)
        return {
            "id": control["id"],
            "description": control["desc"],
            "passed": passed,
            "output": output[:500],
            "remediation": control.get("remediation", "Check manually.")
        }
    except Exception as e:
        return {
            "id": control["id"],
            "description": control["desc"],
            "passed": False,
            "output": f"Error: {str(e)}",
            "remediation": "Run manually."
        }

# ---------- WINDOWS CHECKS (via WinRM) ----------
import winrm

def run_windows_check(control, winrm_session):
    """
    Execute a Windows CIS control check via WinRM.
    Control definition: {"id": "2.1.1", "desc": "...", "script": "Get-ItemProperty ...", "expected": "..."}
    """
    script = control.get("script")
    expected = control.get("expected")
    try:
        result = winrm_session.run_ps(script)
        output = result.std_out.decode('utf-8').strip()
        passed = expected in output if expected else (result.status_code == 0)
        return {
            "id": control["id"],
            "description": control["desc"],
            "passed": passed,
            "output": output[:500],
            "remediation": control.get("remediation", "Check manually.")
        }
    except Exception as e:
        return {
            "id": control["id"],
            "description": control["desc"],
            "passed": False,
            "output": f"Error: {str(e)}",
            "remediation": "Run manually."
        }

# ---------- LOAD CONTROLS ----------
def load_controls(os_type):
    if os_type == "linux":
        with open(LINUX_CONTROLS_FILE, 'r') as f:
            return json.load(f)
    elif os_type == "windows":
        with open(WINDOWS_CONTROLS_FILE, 'r') as f:
            return json.load(f)
    else:
        return []

# ---------- GENERATE HTML REPORT ----------
def generate_report(results, os_type):
    passed = sum(1 for r in results if r["passed"])
    total = len(results)
    percent = (passed/total*100) if total else 0

    template_str = """
<!DOCTYPE html>
<html>
<head>
    <title>CIS Compliance Report</title>
    <meta charset="UTF-8">
    <style>
        body { font-family: Arial, sans-serif; background: #f4f4f4; padding: 20px; }
        .container { max-width: 1200px; margin: auto; background: white; padding: 20px; border-radius: 8px; }
        .summary { display: flex; gap: 20px; margin: 20px 0; }
        .box { padding: 15px; border-radius: 5px; flex: 1; text-align: center; color: white; }
        .pass { background: #28a745; }
        .fail { background: #dc3545; }
        .score { background: #007bff; }
        table { width: 100%; border-collapse: collapse; margin-top: 20px; }
        th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
        th { background: #f2f2f2; }
        .passed { background: #d4edda; }
        .failed { background: #f8d7da; }
        .remediation { font-size: 0.9em; color: #555; }
    </style>
</head>
<body>
    <div class="container">
        <h1>CIS Benchmark Audit Report</h1>
        <p>OS: {{ os_type }} | Generated: {{ timestamp }}</p>
        <div class="summary">
            <div class="box pass">Passed: {{ passed }}</div>
            <div class="box fail">Failed: {{ failed }}</div>
            <div class="box score">Compliance: {{ "%.1f"|format(percent) }}%</div>
        </div>
        <table>
            <thead>
                <tr><th>ID</th><th>Description</th><th>Result</th><th>Output</th><th>Remediation</th></tr>
            </thead>
            <tbody>
                {% for r in results %}
                <tr class="{{ 'passed' if r.passed else 'failed' }}">
                    <td>{{ r.id }}</td>
                    <td>{{ r.description }}</td>
                    <td>{{ "✅ PASS" if r.passed else "❌ FAIL" }}</td>
                    <td><pre>{{ r.output }}</pre></td>
                    <td class="remediation">{{ r.remediation }}</td>
                </tr>
                {% endfor %}
            </tbody>
        </table>
    </div>
</body>
</html>
    """
    template = jinja2.Template(template_str)
    html = template.render(
        os_type=os_type,
        timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        passed=passed,
        failed=total-passed,
        percent=percent,
        results=results
    )
    with open(OUTPUT_REPORT, 'w') as f:
        f.write(html)
    print(f"[*] Report saved to {OUTPUT_REPORT}")

# ---------- MAIN ----------
def main():
    os_type = detect_os()
    if os_type == "unknown":
        print("[!] Unsupported OS.")
        sys.exit(1)

    controls = load_controls(os_type)
    if not controls:
        print(f"[!] No controls file found for {os_type}.")
        sys.exit(1)

    print(f"[*] Running CIS audit on {os_type}...")

    results = []
    if os_type == "linux":
        for ctrl in controls:
            print(f"  Checking {ctrl['id']}...")
            results.append(run_linux_check(ctrl))
    elif os_type == "windows":
        # For Windows, we need credentials
        host = input("Enter target Windows IP: ")
        user = input("Username (domain\\user): ")
        password = input("Password: ")
        session = winrm.Session(host, auth=(user, password), transport='ntlm')
        for ctrl in controls:
            print(f"  Checking {ctrl['id']}...")
            results.append(run_windows_check(ctrl, session))

    generate_report(results, os_type)
    print("[+] Audit complete.")

if __name__ == "__main__":
    main()