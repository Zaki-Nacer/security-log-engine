"""Lazy transformation pipeline for Python 3.10+.

Standalone contract: accept strings, dictionaries with a level, and
(IP, port, protocol) tuples. Return dictionaries and skip invalid entries.
Extra dictionary fields and payload contents are preserved.
Optional message and ip fields must be strings. User may be None;
timestamp may be a string or datetime.
Optional connection metadata must be a valid (IP, port, protocol) tuple.
Use parsed=True with LecteurLog.entrees(): its strings are parsing failures,
whereas legitimate text payloads remain inside dictionaries.
"""

from collections.abc import Iterable, Iterator
from datetime import datetime
from ipaddress import ip_address
from typing import Any


LEVELS = {"INFO", "WARNING", "ERROR", "CRITICAL"}


def is_valid_connection(connection: object) -> bool:
    """Check connection metadata without making a network request."""
    if not isinstance(connection, tuple) or len(connection) != 3:
        return False
    ip, port, protocol = connection
    if not isinstance(ip, str) or not isinstance(protocol, str):
        return False
    try:
        ip_address(ip.strip())
    except ValueError:
        return False
    return type(port) is int and 0 <= port <= 65535 and bool(protocol.strip())


def is_valid_record(record: dict[str, Any]) -> bool:
    """Validate known fields while allowing extra fields."""
    level = record.get("level")
    if not isinstance(level, str) or level.strip().upper() not in LEVELS:
        return False
    for field in ("message", "ip"):
        if field in record and not isinstance(record[field], str):
            return False
    if record.get("user") is not None:
        if not isinstance(record["user"], str):
            return False
    if "timestamp" in record:
        if not isinstance(record["timestamp"], (str, datetime)):
            return False
    if "ip" in record:
        try:
            ip_address(record["ip"].strip())
        except ValueError:
            return False
    if "connection" in record:
        return is_valid_connection(record["connection"])
    return True


def is_valid_log(log: object) -> bool:
    """Check the supported formats before normalization."""
    match log:
        case str() as message:
            return bool(message.strip())
        case dict() as record:
            return is_valid_record(record)
        case tuple() as connection:
            return is_valid_connection(connection)
        case _:
            return False


def filter_logs(
    logs: Iterable[object], *, parsed: bool = False
) -> Iterator[object]:
    """Skip invalid entries; parsed mode only accepts dictionaries."""
    if parsed:
        logs = filter(lambda log: isinstance(log, dict), logs)
    return filter(lambda log: is_valid_log(log), filter(None, logs))


def normalize_log(log: object) -> dict[str, Any]:
    """Convert a valid entry to a new dictionary."""
    if not is_valid_log(log):
        raise ValueError("Unsupported or invalid log")

    match log:
        case str() as message:
            return {"level": "INFO", "message": message.strip()}
        case dict() as record:
            normalized = record.copy()
            normalized["level"] = record["level"].strip().upper()
            # Preserve identifiers' case and payload contents.
            for field in ("message", "ip", "user", "timestamp"):
                if isinstance(normalized.get(field), str):
                    normalized[field] = normalized[field].strip()
            if "connection" in normalized:
                ip, port, protocol = normalized["connection"]
                normalized["connection"] = (
                    ip.strip(), port, protocol.strip().upper()
                )
            return normalized
        case (ip, port, protocol):
            ip = ip.strip()
            protocol = protocol.strip().upper()
            return {
                "level": "INFO",
                "ip": ip,
                "connection": (ip, port, protocol),
                "message": f"Connection {ip}:{port} ({protocol})",
            }

    raise ValueError("Unsupported log format")


def transform_logs(
    logs: Iterable[object], *, parsed: bool = False
) -> Iterator[dict[str, Any]]:
    """Process lazily; use parsed=True for the module 1 output.

    Example: transform_logs(reader.entrees("data/sample.log"), parsed=True).
    """
    return map(normalize_log, filter_logs(logs, parsed=parsed))
