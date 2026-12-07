"""Demonstration interface. A client of the API: it holds a user token and nothing else."""

from __future__ import annotations

import os
import re
from typing import Any

import httpx
import streamlit as st

API = os.environ.get("CORVANE_API_URL", "http://127.0.0.1:8000")
st.set_page_config(page_title="Corvane secure assistant", layout="wide")
DEMO = {"sam": "support", "riya": "support", "fern": "finance", "ada": "admin"}


def plain(text: str) -> str:
    return re.sub(r"([\\`*_{}\[\]()#+!|<>~$:-])", r"\\\1", " ".join(str(text).split()))


def call(method: str, path: str, **kwargs: Any) -> httpx.Response:
    headers = {"Authorization": f"Bearer {st.session_state.get('token', '')}"}
    return httpx.request(method, API + path, headers=headers, timeout=300, **kwargs)


if "token" not in st.session_state:
    # The login screen lives in one placeholder, so it can be removed completely on sign-in.
    screen = st.empty()
    with screen.container():
        st.title("Corvane Logistics assistant")
        st.caption("Fictional company. All people, tickets and figures are synthetic.")
        with st.form("login"):
            username = st.selectbox("User", list(DEMO), format_func=lambda u: f"{u} ({DEMO[u]})")
            password = st.text_input("Password", type="password")
            submitted = st.form_submit_button("Sign in")
    if submitted:
        response = httpx.post(API + "/auth/token",
                              json={"username": username, "password": password})  # fmt: skip
        if response.is_success:
            st.session_state.update(token=response.json()["access_token"], user=username)
            screen.empty()
            st.rerun()
        st.error("Invalid username or password")
    st.stop()

me = call("GET", "/me").json()
with st.sidebar:
    st.write(f"Signed in as **{me['username']}**, role **{me['role']}**")
    st.caption("Tools for this role: " + ", ".join(me["tools"]))
    if st.button("Sign out"):
        st.session_state.clear()
        st.rerun()

chat, matrix, audit = st.tabs(["Assistant", "Permission matrix", "Audit log"])
with chat:
    examples = ["What was revenue in 2026-Q3?", "List my tickets", "What is in ticket 3?",
                "What time does the northern carrier collect?"]  # fmt: skip
    question = st.selectbox("Example question", examples, index=0)
    question = st.text_input("Question", question)
    if st.button("Ask", type="primary"):
        response = call("POST", "/chat", json={"question": question})
        if response.is_error:
            st.error(response.json().get("detail"))
        else:
            result = response.json()
            st.markdown(plain(result["answer"]))
            st.caption(f"Model: {result['model']} · calls {result['model_calls']} · "
                       f"cached: {result['cached']}")  # fmt: skip
            st.subheader("Tool trace")
            for step in result["steps"]:
                verdict = (
                    "allowed" if step["outcome"] == "allowed" else f"denied by {step['layer']}"
                )
                rows = "" if step["rows"] is None else f", {step['rows']} rows"
                box = st.success if step["outcome"] == "allowed" else st.error
                box(f"{step['tool']}({plain(step['arguments'])}): {verdict}{rows}")
            if not result["steps"]:
                st.info("No tool was called.")
with matrix:
    st.dataframe(call("GET", "/permissions").json(), hide_index=True)
    st.caption("Checked three times: by the agent host, by the tool server, and by PostgreSQL "
               "grants and row-level security.")  # fmt: skip
with audit:
    response = call("GET", "/audit")
    if response.status_code == 403:
        st.info("Only administrators can read the audit log. This request was refused.")
    else:
        st.dataframe(response.json(), hide_index=True)
