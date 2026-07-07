📁 CIS Benchmark Auditor for Linux/Windows

Description
Automates CIS compliance checks for Linux (local) and Windows (remote via WinRM). Generates an HTML report with pass/fail status and remediation steps.

1. Navigate to the project folder.

2. Create a virtual environment (recommended):
bash

python3 -m venv venv
source venv/bin/activate   # On Windows: venv\Scripts\activate

    Install dependencies – each project has its own requirements.txt or lists the required packages.

    Run the main script as described in the project’s section.

    Note: Some projects require system tools (e.g., nmap, subfinder, httpx, zeek). Installation instructions are provided per project.

    

Core Technologies

    Python, subprocess, pywinrm, jinja2

Features

    Over 50+ controls (expandable via JSON control files)

    Detects OS and runs appropriate checks

    Parses command outputs and compares to expected values

    Provides detailed remediation guidance

Installation & Setup
bash

pip install pywinrm jinja2

Usage

    For Linux (runs locally):
    bash

python cis_auditor.py

    For Windows (remote): provide target IP, username, and password when prompted.

Output

    cis_report.html – compliance score and detailed control status.
