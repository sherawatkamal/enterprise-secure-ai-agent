"""JSON logs. Fields are allow-listed, so questions, tool results and tokens never reach a log."""

from __future__ import annotations

import json
import logging

FIELDS = ("tool", "outcome", "layer", "user_id", "role", "error", "status")


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {"time": self.formatTime(record), "level": record.levelname,
                   "logger": record.name, "message": record.getMessage()}  # fmt: skip
        payload |= {k: getattr(record, k) for k in FIELDS if hasattr(record, k)}
        return json.dumps(payload)


def configure_logging() -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger("corvane")
    root.handlers, root.propagate = [handler], False
    root.setLevel(logging.INFO)
    for noisy in ("httpx", "httpx2", "mcp"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
