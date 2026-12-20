from datetime import datetime, timedelta, timezone


def create_alert(event, rule_id, title, severity, description, mitre_id):
    return {
        "alert_id": f"EDR-{event['event_id']}-{rule_id}",
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "description": description,
        "event_id": event["event_id"],
        "computer": event["computer"],
        "user": event.get("user", "Unknown"),
        "timestamp": event["timestamp"],
        "mitre_attack": mitre_id,
        "simulation": True,
    }


def detect_encoded_powershell(events):
    alerts = []

    for event in events:
        if event["event_id"] != 1:
            continue

        process = event.get("process_name", "").lower()
        command = event.get("command_line", "").lower()
        parent = event.get("parent_process", "").lower()

        if process == "powershell.exe" and (
            "-encodedcommand" in command or "-enc " in command
        ):
            alerts.append(create_alert(
                event,
                "EDR-001",
                "Encoded PowerShell Execution",
                "HIGH",
                "PowerShell was launched with an encoded command.",
                "T1059.001",
            ))

        if process == "powershell.exe" and parent in {
            "winword.exe",
            "excel.exe",
            "outlook.exe",
        }:
            alerts.append(create_alert(
                event,
                "EDR-002",
                "Office Application Spawned PowerShell",
                "HIGH",
                "An Office application launched PowerShell.",
                "T1059.001",
            ))

    return alerts


def detect_failed_logins(events, threshold=3):
    alerts = []
    failures = {}

    for event in events:
        if event["event_id"] != 4625:
            continue

        key = (
            event.get("user"),
            event.get("source_ip"),
            event.get("computer"),
        )
        failures.setdefault(key, []).append(event)

    for key, matching_events in failures.items():
        matching_events.sort(key=lambda item: item["timestamp"])

        for index, event in enumerate(matching_events):
            current = datetime.fromisoformat(
                event["timestamp"].replace("Z", "+00:00")
            )

            window_start = current - timedelta(minutes=10)

            window_events = [
                item for item in matching_events
                if window_start <= datetime.fromisoformat(
                    item["timestamp"].replace("Z", "+00:00")
                ) <= current
            ]

            if len(window_events) >= threshold:
                alerts.append(create_alert(
                    event,
                    "EDR-003",
                    "Multiple Failed Logon Attempts",
                    "MEDIUM",
                    f"{len(window_events)} failed logons detected "
                    f"for {key[0]} from {key[1]} within 10 minutes.",
                    "T1110",
                ))
                break

    return alerts


def detect_account_changes(events):
    alerts = []

    for event in events:
        if event["event_id"] == 4720:
            alerts.append(create_alert(
                event,
                "EDR-004",
                "New Windows User Account Created",
                "MEDIUM",
                f"New account created: {event.get('target_user')}.",
                "T1136.001",
            ))

        if event["event_id"] == 4732:
            alerts.append(create_alert(
                event,
                "EDR-005",
                "Privileged Group Membership Change",
                "HIGH",
                f"{event.get('target_user')} added to "
                f"{event.get('group_name')}.",
                "T1098",
            ))

    return alerts


def detect_suspicious_network(events):
    alerts = []

    for event in events:
        if event["event_id"] != 3:
            continue

        destination = event.get("destination_ip", "")

        if destination.startswith("203.0.113."):
            alerts.append(create_alert(
                event,
                "EDR-006",
                "Connection to Documentation Test IP",
                "LOW",
                f"Connection to reserved test address {destination}. "
                "This is a lab indicator, not proof of malicious activity.",
                  "Not mapped",
            ))

    return alerts


def run_detections(events):
    alerts = []

    alerts.extend(detect_encoded_powershell(events))
    alerts.extend(detect_failed_logins(events))
    alerts.extend(detect_account_changes(events))
    alerts.extend(detect_suspicious_network(events))

    return alerts