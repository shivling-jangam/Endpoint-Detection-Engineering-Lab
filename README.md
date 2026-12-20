# 🛡️ Endpoint Detection Engineering Lab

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
```

## 🔍 Detection Rules

| Rule ID | Detection | Severity | MITRE ATT&