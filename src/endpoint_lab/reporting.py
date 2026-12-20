import csv
import json

from datetime import datetime, timezone
from pathlib import Path


def export_reports(
    alerts: list[dict],
    summary: dict,
    output_dir: str | Path = "reports"
) -> dict[str, Path]:
    """Export synthetic endpoint detection reports as CSV and JSON."""

    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    csv_path = output_path / "endpoint_alerts.csv"
    json_path = output_path / "endpoint_alerts.json"

    # Export alerts to CSV
    fieldnames = list(alerts[0].keys()) if alerts else []

    with csv_path.open(
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        if fieldnames:
            writer = csv.DictWriter(
                file,
                fieldnames=fieldnames
            )
            writer.writeheader()
            writer.writerows(alerts)

    # Create structured JSON report
    report = {
        "report_name": "Endpoint Detection Engineering Report",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "simulation": True,
        "total_alerts": len(alerts),
        "event_summary": summary,
        "alerts": alerts,
    }

    with json_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    return {
        "csv": csv_path,
        "json": json_path,
    }