"""
This middleware sends website logs to my SOC server.

Simple meaning: every time a visitor opens a page on my Django
website, this code makes one small log (IP, page path, status code,
browser name) and sends it to the SOC server. Then SOC server
checks - is this normal visitor or attacker?

Two important rules I followed:

1. Website should never become slow.
   Logs go in a small queue. One background thread sends them.
   Visitor does not wait for SOC server.

2. Website should never break because of SOC.
   If SOC server is down or sleeping, log is simply dropped.
   Website works normally like before.

To turn it on, set two environment variables in hosting dashboard:
    SOC_INGEST_URL=https://your-soc-server-url/ingest
    SOC_TOKEN=your-secret-token

If any one variable is missing, middleware does nothing.
So it is safe to keep this code in project always.
"""

import json
import queue
import threading
import urllib.request
from datetime import datetime, timezone

from django.conf import settings

# Small queue. Maximum 500 logs waiting.
# If SOC server is down for long time, queue becomes full and
# new logs are dropped. This saves website memory.
_log_queue = queue.Queue(maxsize=500)
_worker_started = False
_worker_lock = threading.Lock()


def _client_ip(request):
    """Find real visitor IP address.

    Website is behind proxy (Render / Cloudflare), so direct IP
    is proxy IP, not visitor IP. Real IP comes in headers.
    First check Cloudflare header, then X-Forwarded-For header.
    """
    cf_ip = request.headers.get("CF-Connecting-IP")
    if cf_ip:
        return cf_ip.strip()
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        # First IP in list is real visitor. Rest are proxies.
        return forwarded.split(",")[0].strip()
    return request.META.get("REMOTE_ADDR", "")


def _send(payload):
    """Send one log to SOC server.

    If sending fails, do nothing. No error, no crash.
    Timeout is 15 seconds because my SOC machine sometimes
    sleeps and needs time to wake up. This runs in background
    thread, so visitor never waits for this.
    """
    try:
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            settings.SOC_INGEST_URL,
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {settings.SOC_TOKEN}",
            },
        )
        urllib.request.urlopen(req, timeout=15).close()
    except Exception:
        pass  # SOC is down. Drop log, keep website fast.


def _worker():
    # This thread runs in background forever.
    # It takes log from queue one by one and sends to SOC.
    while True:
        payload = _log_queue.get()
        try:
            _send(payload)
        finally:
            _log_queue.task_done()


def _ensure_worker():
    # Start background thread only one time.
    # Lock is used so two requests do not start two threads.
    global _worker_started
    if _worker_started:
        return
    with _worker_lock:
        if not _worker_started:
            thread = threading.Thread(
                target=_worker, name="soc-log-shipper", daemon=True
            )
            thread.start()
            _worker_started = True


class SocLogMiddleware:
    """Main middleware class. Django calls this for every request."""

    def __init__(self, get_response):
        self.get_response = get_response
        # Middleware is ON only when both settings are present.
        self.enabled = bool(
            getattr(settings, "SOC_INGEST_URL", "")
            and getattr(settings, "SOC_TOKEN", "")
        )

    def __call__(self, request):
        # First give normal response to visitor.
        response = self.get_response(request)
        # Then try to save log. If anything goes wrong,
        # ignore it. Logging should never break a page.
        if self.enabled:
            try:
                self._enqueue(request, response)
            except Exception:
                pass
        return response

    def _enqueue(self, request, response):
        # CSS/JS/image files are not important for security.
        # If static file loaded fine, do not send log.
        # This keeps queue free for important requests.
        if request.path.startswith("/static/") and response.status_code < 400:
            return

        # This is the log we send to SOC server.
        payload = {
            "ip": _client_ip(request),
            "method": request.method,
            "path": request.get_full_path()[:2048],
            "status": response.status_code,
            "user_agent": request.headers.get("User-Agent", "")[:512],
            "referer": request.headers.get("Referer", "")[:512],
            "timestamp": datetime.now(timezone.utc).isoformat(),
            # Change this to your website name.
            "source": "my-website",
        }
        _ensure_worker()
        try:
            _log_queue.put_nowait(payload)
        except queue.Full:
            pass  # Queue full. Drop log, do not block website.
