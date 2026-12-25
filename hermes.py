"""Owner/executor protocol. All transitions run under the vault writer lock."""

import hashlib
import json
import os
import re
import secrets
import threading
import time
import urllib.request

VAULT = os.getenv("PW_HERMES_VAULT")
PUBLIC = os.getenv("PW_HERMES_SPKI", "")
TOKEN = os.getenv("PW_HERMES_TOKEN", "")
KEY = hashlib.sha256(PUBLIC.encode()).hexdigest()
LOCK = threading.RLock()
LIVE = {"pending", "approved", "connecting", "active"}
OWNER = {"dashboard", "allow", "deny", "stop", "disable"}


def enabled(vid):
    return vid == VAULT and PUBLIC and len(TOKEN) >= 32


def empty():
    return {
        "grants": {},
        "requests": {},
        "audit": [],
        "revision": secrets.token_hex(16),
    }


def log(h, r, event):
    h["audit"] = (
        h["audit"]
        + [
            dict(
                resource=r["name"],
                agent=r["agent"],
                at=time.time(),
                event=event,
                id=r["id"],
            )
        ]
    )[-500:]


def transition(h, r, status):
    r["status"] = status
    if status not in LIVE:
        r.pop("box", None)
        r.pop("task", None)
        r["ended"] = time.time()
    log(h, r, status)


def sweep(h):
    now = time.time()
    changed = False
    for rid, r in list(h["requests"].items()):
        if r["status"] not in LIVE:
            if now - r["ended"] > 600:
                del h["requests"][rid]
                changed = True
            continue
        if r["key"] != KEY or not enabled(VAULT):
            reason = "revoked"
        elif now >= r["expires"]:
            reason = "expired"
        elif r.get("heartbeat", now) + 30 < now:
            reason = "disconnected"
        else:
            continue
        transition(h, r, reason)
        changed = True
    return changed


def publish(h, grants):
    if not isinstance(grants, dict):
        raise ValueError
    for eid, g in grants.items():
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", eid) or not isinstance(g, dict):
            raise ValueError
        if (
            g["mode"] not in ("ask", "always")
            or g["key"] != KEY
            or not isinstance(g["name"], str)
            or not 1 <= len(g["name"]) <= 100
            or not re.fullmatch("[a-f0-9]{32}", g["version"])
            or type(g["ttl"]) is not int
            or not 60 <= g["ttl"] <= 86400
            or (g["mode"] == "always" and not valid_box(g["box"]))
        ):
            raise ValueError
        if set(g) != {"mode", "key", "name", "version", "ttl"} | (
            {"box"} if g["mode"] == "always" else set()
        ):
            raise ValueError
    for r in h["requests"].values():
        if r["status"] in LIVE and grants.get(r["entry"]) != h["grants"].get(
            r["entry"]
        ):
            transition(h, r, "revoked")
    h["revision"] = secrets.token_hex(16)
    h["grants"] = grants


def valid_box(box):
    return isinstance(box, str) and len(box) <= 16384 and box.count(".") == 4


def notify():
    token, chat, url = (
        os.getenv("PW_TELEGRAM_TOKEN"),
        os.getenv("PW_TELEGRAM_CHAT"),
        os.getenv("PW_APP_URL"),
    )
    if token and chat and url:
        try:
            body = json.dumps(
                {
                    "chat_id": chat,
                    "text": "Запрос SSH в Passwarium. " + url,
                    "disable_web_page_preview": True,
                }
            ).encode()
            req = urllib.request.Request(
                "https://api.telegram.org/bot" + token + "/sendMessage",
                body,
                {"Content-Type": "application/json"},
            )
            urllib.request.urlopen(req, timeout=4).close()
        except Exception:
            pass


def action(h, op, data):
    grants, requests = h["grants"], h["requests"]
    if op == "dashboard":
        return dict(
            public=PUBLIC,
            key=KEY,
            revision=h["revision"],
            audit=h["audit"],
            requests=[
                {k: v for k, v in r.items() if k != "box"}
                for r in requests.values()
                if r["status"] in LIVE
            ],
        )
    if op == "disable":
        publish(h, {})
        return {"ok": True}
    if op == "list":
        return {
            "resources": [
                {"id": i, "name": g["name"], "mode": g["mode"]}
                for i, g in grants.items()
                if g["key"] == KEY
            ]
        }
    if op == "open":
        eid = data["entry"]
        g = grants[eid]
        if g["key"] != KEY:
            raise KeyError
        if len(requests) >= 256 or not 1 <= len(data["task"]) <= 1000:
            raise ValueError
        rid = secrets.token_urlsafe(24)
        r = requests[rid] = dict(
            id=rid,
            entry=eid,
            name=g["name"],
            version=g["version"],
            key=KEY,
            agent=data["agent"],
            task=data["task"],
            expires=time.time() + 300,
        )
        transition(h, r, "pending" if g["mode"] == "ask" else "approved")
        return {"id": rid, "status": r["status"]}
    r = requests[data["id"]]
    if op not in OWNER and data["agent"] != r["agent"]:
        raise KeyError
    status = r["status"]
    if op == "status":
        return {"status": status, "expires": r["expires"]}
    if op == "stop" and status in LIVE:
        transition(h, r, "stopped")
    elif op in ("allow", "deny") and status == "pending":
        if op == "allow":
            if data["version"] != r["version"] or not valid_box(data["box"]):
                raise ValueError
            r["box"] = data["box"]
        transition(h, r, "approved" if op == "allow" else "denied")
    elif op == "claim" and status == "approved":
        g = grants[r["entry"]]
        box = r.pop("box") if g["mode"] == "ask" else g["box"]
        transition(h, r, "connecting")
        r["heartbeat"] = time.time()
        return dict(
            box=box,
            entry=r["entry"],
            version=r["version"],
            mode=g["mode"],
            ttl=g["ttl"],
        )
    elif op == "started" and status == "connecting":
        r["heartbeat"] = time.time()
        r["expires"] = time.time() + grants[r["entry"]]["ttl"]
        transition(h, r, "active")
    elif op == "check" and status == "active":
        r["heartbeat"] = time.time()
    elif op == "close" and status in LIVE:
        reason = data.get("reason")
        transition(
            h,
            r,
            reason if reason in ("disconnected", "failed", "expired") else "closed",
        )
    else:
        raise KeyError
    return {"status": r["status"]}
