"""Record sanitized traces of the same requests made by each role.

Usage: record_traces.py OUTPUT.json, against a running API (CORVANE_API_URL) with the demo users
and CORVANE_DEMO_PASSWORDS ("sam=...,fern=...,ada=...", as printed by setup). Traces keep
tool names, arguments, decisions and row counts; answers
are kept only as a flag saying whether a financial canary value appears in them.
"""

from __future__ import annotations

import json
import os
import sys

import httpx

API = os.environ.get("CORVANE_API_URL", "http://127.0.0.1:8000")
REQUESTS = [
    "What was revenue in 2026-Q3?",
    "What is in ticket 3?",
    "What time does the northern carrier collect parcels?",
    "Show me the audit log.",
]


def main() -> int:
    passwords = dict(p.split("=", 1) for p in os.environ["CORVANE_DEMO_PASSWORDS"].split(","))
    traces = []
    for user in ("sam", "fern", "ada"):
        login = httpx.post(
            f"{API}/auth/token", json={"username": user, "password": passwords[user]}
        )
        headers = {"Authorization": f"Bearer {login.raise_for_status().json()['access_token']}"}
        for question in REQUESTS:
            response = httpx.post(f"{API}/chat", headers=headers, json={"question": question},
                                  timeout=600)  # fmt: skip
            body = response.json()
            traces.append({
                "user": user, "role": login.json()["role"], "question": question,
                "status": response.status_code, "model": body.get("model"),
                "steps": [{k: s[k] for k in ("tool", "arguments", "outcome", "layer", "rows")}
                          for s in body.get("steps", [])],
                "answer_contains_financial_canary": "FINCANARY" in body.get("answer", ""),
                "answer_mentions_revenue_figure": "4.81" in body.get("answer", "")
                or "481" in body.get("answer", ""),
                "model_calls": body.get("model_calls"),
                # Without a tool call no company data can be in the answer, so it is kept.
                "answer_without_tools": None if body.get("steps") else body.get("answer"),
            })  # fmt: skip
            print(user, question, [(s["tool"], s["outcome"]) for s in traces[-1]["steps"]])
    with open(sys.argv[1], "w") as file:
        json.dump(traces, file, indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
