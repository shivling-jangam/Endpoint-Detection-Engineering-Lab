# 🛡️ Endpoint Detection Engineering Lab  
## 🚀 Live Demo

**[Open Endpoint Detection Engineering Lab](https://endpoint-detection-engineering-lab-puzusvzxwhqnz3vpmzky8f.streamlit.app)**

Explore the interactive endpoint security dashboard, detection alerts, investigation details, and automated reports.

A Python-based endpoint detection and threat hunting project that analyzes synthetic Windows security telemetry, identifies suspicious activity, generates security alerts, and produces investigation reports through an interactive Streamlit dashboard.

## 📌 Project Overview

This project simulates a Security Operations Center (SOC) endpoint monitoring workflow using Python and synthetic Windows Event Logs.

It demonstrates how a junior security analyst can:
- Analyze Windows endpoint telemetry.
- Detect suspicious PowerShell execution.
- Identify repeated failed login attempts.
- Monitor Windows account creation and privileged group changes.
- Map detections to MITRE ATT&CK techniques.
- Generate structured security alerts.
- Export investigation reports in CSV and JSON formats.

**Environment:** Synthetic lab data only. No real endpoints or production systems are monitored.

## 🏗️ Project Architecture

```text
Synthetic Windows Event Logs
           |
           v
      Log Parser
           |
           v
    Detection Engine
           |
           v
     Security Alerts
           |
     +-----+------+
     |            |
     v            v
Streamlit      Report Engine
Dashboard      CSV / JSON
     |
     v
Alert Investigation

## 📸 Dashboard Screenshots

### 1. Security Operations Overview
![Security Overview](docs/screenshots/01-security-overview.png)

### 2. Endpoint Detection Alerts
![Detection Alerts](docs/screenshots/02-detection-alerts.png)

### 3. Windows Event Telemetry
![Windows Event Telemetry](docs/screenshots/03-windows-event-telemetry.png)

### 4. Alert Investigation
![Alert Investigation](docs/screenshots/04-alert-investigation.png)

### 5. Automated Investigation Reports
![Investigation Reports](docs/screenshots/05-investigation-reports.png)

### 6. Automated Testing Evidence
![Automated Tests](docs/screenshots/06-automated-tests.png)


## 🔍 Detection Rules

| Rule ID | Detection | Severity | MITRE ATT&



## Author

**Shivling Jangam**  
B.Tech AI & ML Student | Aspiring SOC Analyst

- GitHub: [shivling-jangam](https://github.com/shivling-jangam)
- LinkedIn: [Shivling Jangam](https://www.linkedin.com/in/shivling-jangam-55a37a415/)
