import json
from pathlib import Path
from typing import Any


REQUIRED_FIELDS = {
    "event_id",
    "source",
    "timestamp",
    "computer",
    "simulation",
}


def load_events(file_path: str | Path) -> list[dict[str, Any]]:
    """Load and validate synthetic Windows event logs."""

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"Log file not found: {path}")

    with path.open("r", encoding="utf-8") as file:
        events = json.load(file)

    if not isinstance(events, list):
        raise ValueError("Expected a JSON list of Windows events.")

    validated_events = []

    for index, event in enumerate(events):
        if not isinstance(event, dict):
            raise ValueError(f"Event {index} must be a JSON object.")

        missing = REQUIRED_FIELDS - event.keys()

        if missing:
            raise ValueError(
                f"Event {index} is missing fields: {sorted(missing)}"
            )

        if event["simulation"] is not True:
            raise ValueError(
                f"Event {index} is not marked as synthetic lab data."
            )

        if not isinstance(event["event_id"], int):
            raise ValueError(f"Event {index} has an invalid event_id.")

        if not isinstance(event["timestamp"], str):
            raise ValueError(f"Event {index} has an invalid timestamp.")

        validated_events.append(event)

    return validated_events


def summarize_events(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Generate a basic summary of Windows event telemetry."""

    event_counts: dict[str, int] = {}

    for event in events:
        event_id = str(event["event_id"])
        event_counts[event_id] = event_counts.get(event_id, 0) + 1

    return {
        "total_events": len(events),
        "event_counts": event_counts,
        "unique_computers": len(
            {event["computer"] for event in events}
        ),
        "synthetic_events": sum(
            event["simulation"] is True for event in events
        ),
    }