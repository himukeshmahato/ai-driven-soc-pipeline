"""This is the main server file. Everything starts from here.

My Django website is on Render. For every visitor request, the
website sends one small JSON message to this server, on POST /ingest.

This server answers fast: {"status": "queued"}. It does not make my
website wait. The real work happens after that, in the background:

    first check -> AbuseIPDB -> AI model -> save in database -> alert

How to run by hand:
    uvicorn app.main:app --host 0.0.0.0 --port 8000

On my machine, install.sh makes this a systemd service. Then it
starts by itself when the machine starts.
"""

import html
import logging
import secrets
import time
from typing import Any, Optional

from fastapi import BackgroundTasks, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from . import alerts, enrichment, prefilter, store, triage
from .config import env, env_int, load_dotenv

load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
log = logging.getLogger("soc.main")

app = FastAPI(title="SOC Pipeline", docs_url=None, redoc_url=None)


# --- What one log message looks like ---------------------------------------

class LogEvent(BaseModel):
    """One visitor request, sent by my Django website.

    ip, path and status are must. Other fields can be empty.
    """

    ip: str
    method: str = "GET"
    path: str
    status: int
    user_agent: str = ""
    timestamp: Optional[str] = None
    referer: Optional[str] = None
    # Query is the part after ? in the URL. It can come as text or
    # as a dict. We accept both, and make it text below.
    query: Optional[Any] = None

    def as_dict(self):
        data = self.model_dump()
        if isinstance(data.get("query"), dict):
            data["query"] = "&".join(
                f"{key}={value}" for key, value in data["query"].items()
            )
        return data


# --- Token check -----------------------------------------------------------
# Only my website can send logs here. It proves itself with a secret
# token. Without the correct token, we say no.

def require_token(authorization=None, token=None):
    """Check the secret token. Wrong token = error 401."""
    expected = env("SOC_TOKEN")
    if not expected:
        # If I forgot to set the token, we accept nothing from anyone.
        # This is safe. Set SOC_TOKEN in .env and restart the server.
        raise HTTPException(status_code=503, detail="SOC_TOKEN is not configured")

    provided = ""
    if authorization and authorization.lower().startswith("bearer "):
        provided = authorization[7:].strip()
    elif token:
        provided = token

    if not provided or not secrets.compare_digest(provided, expected):
        raise HTTPException(status_code=401, detail="invalid or missing token")


# --- Stop double alerts ----------------------------------------------------
# One scanner can hit the same path 500 times. I do not want 500 alerts.
# First hit: full work, AI model and alert. Same IP and same path again
# in 10 minutes: only increase the counter. No new alert.
#
# We keep this list in memory only. If the server restarts, the list is
# empty again. That is okay. Worst case, I get one extra alert.

_recent = {}  # (ip, path) -> {"at": monotonic time, "incident_id": id or None}


def _dedupe_check(ip, path):
    """Is this a repeat attack?

    If yes, return the old incident id. If no, return None.
    This function also remembers this hit. So call it only one time
    for every suspicious request.
    """
    cooldown = env_int("DEDUPE_COOLDOWN_SECONDS", 600)  # 10 minutes
    key = (str(ip or ""), str(path or ""))
    now = time.monotonic()

    # Sometimes clean old entries. The list must not grow forever.
    if len(_recent) > 1000:
        stale = [k for k, v in _recent.items() if now - v["at"] > cooldown]
        for k in stale:
            del _recent[k]

    previous = _recent.get(key)
    if previous and now - previous["at"] < cooldown:
        return previous["incident_id"] or -1  # -1 = repeat, id not known yet

    _recent[key] = {"at": now, "incident_id": None}
    return None


def _dedupe_remember(ip, path, incident_id):
    """Remember which incident id belongs to this IP and path."""
    key = (str(ip or ""), str(path or ""))
    if key in _recent:
        _recent[key]["incident_id"] = incident_id


def clear_dedupe():
    """Clear the repeat list. Only the tests use this."""
    _recent.clear()


# --- The main work ---------------------------------------------------------

def process_event(event):
    """Do the full work for one request.

    Steps: first check, repeat check, AbuseIPDB, AI model, save,
    alert. This function never crashes. If something fails, we write
    it in the log and move on.
    """
    try:
        forward, matched_rules = prefilter.check_event(event)
        if not forward:
            log.debug("Dropped routine traffic: %s %s -> %s",
                      event.get("method"), event.get("path"), event.get("status"))
            return {"forwarded": False, "matched_rules": []}

        repeat_of = _dedupe_check(event.get("ip"), event.get("path"))
        if repeat_of is not None:
            if repeat_of > 0:
                store.increment_occurrences(repeat_of)
            log.info("Repeat hit from %s on %s (de-duplicated, counted only)",
                     event.get("ip"), event.get("path"))
            return {"forwarded": True, "deduped": True, "incident_id": repeat_of}

        intel, enrichment_note = enrichment.enrich_ip(event.get("ip"))
        verdict = triage.triage(event, matched_rules, intel)

        incident = {
            "ip": event.get("ip"),
            "method": event.get("method"),
            "path": event.get("path"),
            "status": event.get("status"),
            "user_agent": event.get("user_agent"),
            "matched_rules": matched_rules,
            "abuse_score": (intel or {}).get("abuse_score"),
            "country": (intel or {}).get("country"),
            "isp": (intel or {}).get("isp"),
            "enrichment_note": enrichment_note,
            **verdict,
        }
        incident_id = store.insert_incident(incident)
        incident["id"] = incident_id
        _dedupe_remember(event.get("ip"), event.get("path"), incident_id)

        sent = alerts.send_alerts(incident)
        if sent:
            store.mark_alerted(incident_id)

        log.info("Incident #%s stored: %s %s %s from %s (alerted via %s)",
                 incident_id, verdict["severity"], verdict["attack_type"],
                 event.get("path"), event.get("ip"), sent or "none")
        return {"forwarded": True, "deduped": False, "incident_id": incident_id}

    except Exception:
        # This part must never crash the server. Write the error in
        # the log and continue with the next request.
        log.exception("Failed to process log event: %r", event)
        return {"forwarded": False, "error": True}


# --- Pages of this server --------------------------------------------------
# POST /ingest     my website sends logs here
# GET  /health     is the server alive? (no token needed)
# GET  /incidents  list of incidents in JSON (token needed)
# GET  /           simple dashboard page in browser (token needed)

@app.post("/ingest")
def ingest(event: LogEvent, background_tasks: BackgroundTasks,
           authorization: Optional[str] = Header(default=None)):
    require_token(authorization=authorization)
    # Answer now, work later. AbuseIPDB and the AI model can take
    # some seconds. My website must never wait for this server.
    background_tasks.add_task(process_event, event.as_dict())
    return {"status": "queued"}


@app.get("/health")
def health():
    return {
        "status": "ok",
        "model": env("OLLAMA_MODEL", "qwen2.5:1.5b"),
        "abuseipdb_configured": bool(env("ABUSEIPDB_API_KEY")),
        "alert_channels": alerts.configured_channels(),
        "incidents_total": store.count_incidents(),
    }


@app.get("/incidents")
def incidents(limit: int = Query(default=50, ge=1, le=500),
              authorization: Optional[str] = Header(default=None)):
    require_token(authorization=authorization)
    return {"incidents": store.recent_incidents(limit)}


SEVERITY_COLORS = {
    "Low": "#2e7d32",
    "Medium": "#b58900",
    "High": "#e65100",
    "Critical": "#c62828",
}


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request, token: Optional[str] = None,
              authorization: Optional[str] = Header(default=None)):
    # In a browser it is hard to send a token header. So for the
    # dashboard page, ?token=... in the URL also works.
    require_token(authorization=authorization, token=token)

    rows = []
    for incident in store.recent_incidents(100):
        severity = incident.get("severity") or "Low"
        color = SEVERITY_COLORS.get(severity, "#666")
        # All log text comes from the attacker. We escape it, so his
        # text cannot run as code in my browser. This stops XSS.
        cell = lambda value: html.escape(str(value if value is not None else "-"))
        rows.append(
            "<tr>"
            f"<td>{cell(incident['id'])}</td>"
            f"<td>{cell(incident['received_at'])}</td>"
            f"<td><span class='badge' style='background:{color}'>"
            f"{cell(severity)}</span></td>"
            f"<td>{cell(incident['attack_type'])}</td>"
            f"<td>{cell(incident['ip'])}<br><small>{cell(incident['country'])}"
            f" · abuse {cell(incident['abuse_score'])}</small></td>"
            f"<td>{cell(incident['method'])} {cell(incident['path'])}"
            f"<br><small>status {cell(incident['status'])} · "
            f"{cell(incident['mitre_id'])} · x{cell(incident['occurrences'])}</small></td>"
            f"<td>{cell(incident['summary'])}"
            f"<br><small>{cell(incident['recommended_action'])}</small></td>"
            "</tr>"
        )

    body = "\n".join(rows) or "<tr><td colspan='7'>No incidents yet. 🎉</td></tr>"
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SOC Pipeline — incidents</title>
<style>
  body {{ background:#121212; color:#e0e0e0; font-family:system-ui,sans-serif;
         margin:0; padding:24px; }}
  h1 {{ font-size:20px; margin:0 0 4px; }}
  p {{ color:#9e9e9e; margin:0 0 16px; font-size:14px; }}
  table {{ border-collapse:collapse; width:100%; font-size:14px; }}
  th, td {{ border-bottom:1px solid #333; padding:8px 10px; text-align:left;
            vertical-align:top; }}
  th {{ color:#9e9e9e; font-weight:600; }}
  small {{ color:#9e9e9e; }}
  .badge {{ color:#fff; border-radius:10px; padding:2px 10px; font-size:12px;
            font-weight:600; white-space:nowrap; }}
</style>
</head>
<body>
<h1>🛡️ SOC Pipeline — recent incidents</h1>
<p>Newest first, last 100. Refresh the page for newer ones.</p>
<table>
<tr><th>#</th><th>Received (UTC)</th><th>Severity</th><th>Attack</th>
<th>Source</th><th>Request</th><th>Summary / action</th></tr>
{body}
</table>
</body>
</html>"""
