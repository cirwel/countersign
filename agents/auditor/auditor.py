#!/usr/bin/env python3
"""Auditor: a small UNITARES agent whose job is re-checking Watcher's record.

Each cycle it runs `countersign verify` on Watcher's published trail against a
public Concordium testnet node and checks the result in to UNITARES as one
record. Countersign then anchors Auditor's own record through the x402 witness
path, so Auditor is both a consumer of `verify` and a live subject of `watch`.

Usage:
  python3 agents/auditor/auditor.py mint                 # once: create the identity
  python3 agents/auditor/auditor.py run --interval 120 --count 40

The state file (uuid, session id, continuity token) is written mode 0600 to
$COUNTERSIGN_AUDITOR_STATE or ~/.config/countersign/auditor.json.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

from unitares_sdk.client import GovernanceClient

REPO = Path(__file__).resolve().parents[2]
STATE = Path(os.environ.get("COUNTERSIGN_AUDITOR_STATE", Path.home() / ".config/countersign/auditor.json"))
MCP_URL = os.environ.get("UNITARES_MCP_URL", "http://127.0.0.1:8767/mcp/")
BADGE = "JyP9UYjHZ84JsGq5rAC2F"  # Watcher, token 1315
TRAIL = REPO / "trail/watcher.jsonl"


def save_state(d: dict) -> None:
    STATE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE.with_suffix(".tmp")
    tmp.unlink(missing_ok=True)
    # Created 0600, so the continuity token is never readable by others, even briefly.
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(d, indent=2))
    os.replace(tmp, STATE)


def load_state() -> dict:
    return json.loads(STATE.read_text()) if STATE.exists() else {}


def run_verify() -> str:
    """Runs verify on Watcher's trail and returns a one-line summary."""
    t0 = time.monotonic()
    try:
        p = subprocess.run(
            ["node", "src/cli.mjs", "verify", "--badge", BADGE, "--trail", str(TRAIL)],
            cwd=REPO, capture_output=True, text=True, timeout=300,
        )
    except subprocess.TimeoutExpired:
        # Still a check-in: a verifier that hangs is worth recording, and retrying forever records nothing.
        return "Auditor: verify Watcher (token 1315) did not finish within 300s; no verdict. [testnet node]"
    secs = time.monotonic() - t0
    out = p.stdout + p.stderr
    passes = len(re.findall(r"^PASS\b", out, re.M))
    fails = len(re.findall(r"^FAIL\b", out, re.M))
    anchors = len(re.findall(r"^PASS\s+records 1\.\.\d+ match", out, re.M))
    verdict = re.search(r"^(VERIFIED: .*|NOT VERIFIED.*|FAILED.*)$", out, re.M)
    head = verdict.group(1) if verdict else f"verify exited {p.returncode} with no verdict line"
    # Name the first failing check, so a node outage is not read as a tampered record.
    first_fail = re.search(r"^FAIL\b\s*(.*)$", out, re.M)
    why = f" First failure: {first_fail.group(1).strip()[:160]}" if first_fail else ""
    return (
        f"Auditor: verify Watcher (token 1315) exit {p.returncode}: {head} "
        f"[{passes} pass, {fails} fail, {anchors} anchors matched, {secs:.0f}s, testnet node]{why}"
    )


async def mint() -> None:
    st = load_state()
    if st.get("uuid"):
        print("already minted:", st["uuid"])
        return
    async with GovernanceClient(mcp_url=MCP_URL) as c:
        r = await c.onboard(
            "Auditor", model_type="script", client_hint="countersign-auditor",
            force_new=True, retry=False,
        )
        save_state({"uuid": r.uuid, "client_session_id": r.client_session_id,
                    "continuity_token": r.continuity_token})
        print("minted Auditor:", r.uuid)


async def run(interval: int, count: int) -> None:
    if shutil.which("node") is None:
        sys.exit("node is not on PATH; Auditor needs it to run verify")
    st = load_state()
    if not st.get("uuid"):
        sys.exit("run `mint` first")
    done = 0
    while done < count:
        try:
            async with GovernanceClient(mcp_url=MCP_URL) as c:
                ir = await c.identity(agent_uuid=st["uuid"], continuity_token=st.get("continuity_token"))
                if ir.uuid != st["uuid"]:
                    sys.exit(f"identity resolved to {ir.uuid}, expected {st['uuid']}; refusing to check in")
                st.update(client_session_id=ir.client_session_id,
                          continuity_token=ir.continuity_token or st.get("continuity_token"))
                save_state(st)
                while done < count:
                    text = await asyncio.to_thread(run_verify)
                    res = await c.checkin(text, complexity=0.1, epistemic_class="agent_report")
                    done += 1
                    print(time.strftime("%H:%M:%SZ", time.gmtime()), done, getattr(res, "verdict", "?"), text, flush=True)
                    if done < count:
                        await asyncio.sleep(interval)
        except Exception as e:  # reconnect on transport errors, keep the same identity
            print("cycle error, reconnecting in 30s:", repr(e), flush=True)
            await asyncio.sleep(30)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["mint", "run"])
    ap.add_argument("--interval", type=int, default=120)
    ap.add_argument("--count", type=int, default=40)
    a = ap.parse_args()
    asyncio.run(mint() if a.cmd == "mint" else run(a.interval, a.count))


if __name__ == "__main__":
    main()
