"""This file is the first check. It decides: is this request suspicious?

Most visitors of my website are normal people. They open normal pages
and get status 200. I do not want to send all of them to the AI model.
That will waste CPU for nothing.

So this file drops the normal requests. It keeps only:

  * error answers, like 401, 403, 404, 429 and 500
  * requests for secret files, like /.env, /admin, /.git
  * requests with attack words inside, like "union select"
  * requests from scanner tools, like sqlmap and nikto

You can edit the lists below. If you add a new path or a new attack
word here, the full project will use it. No other file needs change.
"""

from urllib.parse import unquote_plus

# A normal visitor never asks for these paths. So if someone asks for
# one of these, it is suspicious. Even if the answer was 200.
SENSITIVE_PATHS = [
    "/.env",
    "/.git",
    "/.aws",
    "/.svn",
    "/admin",
    "/wp-admin",
    "/wp-login",
    "/wp-config",
    "/phpmyadmin",
    "/pma",
    "/config",
    "/backup",
    "/actuator",
    "/etc/passwd",
    "/etc/shadow",
    "/proc/self",
    "/server-status",
    "/.well-known/security.txt.bak",
    "id_rsa",
    ".sql",
    ".bak",
    ".zip",
    ".tar.gz",
]

# Attack words. We search for them in the path, in the query part of
# the URL, and in the user agent.
# We first make everything small letters and decode the URL. So an
# attacker cannot hide with capital letters or with codes like %20.
ATTACK_SIGNATURES = [
    "union select",
    "union all select",
    "or 1=1",
    "' or '",
    "drop table",
    "information_schema",
    "../",
    "..\\",
    "<script",
    "javascript:",
    "onerror=",
    "onload=",
    "; cat",
    ";cat",
    "| cat",
    "&& cat",
    "$(",
    "`",          # backtick command substitution
    "/bin/sh",
    "/bin/bash",
    "cmd.exe",
    "powershell",
    "eval(",
    "base64_decode",
    "${jndi:",    # Log4Shell-style probes
]

# Names of famous scanner tools. These tools write their name in the
# user agent, so we can catch them easily.
SCANNER_USER_AGENTS = [
    "sqlmap",
    "nikto",
    "nmap",
    "hydra",
    "dirbuster",
    "gobuster",
    "ffuf",
    "zgrab",
    "masscan",
    "wpscan",
    "nuclei",
    "acunetix",
    "nessus",
    "openvas",
    "metasploit",
]

# I did NOT put curl and python-requests in this list. Many normal
# health-check services use them. If I block them, I will get many
# false alerts. You can add them here if you want.
#
# These status codes are always suspicious for us. Other 4xx and 5xx
# codes are also kept. This list is only to show the important ones.
ALWAYS_FORWARD_STATUSES = {401, 403, 404, 405, 429}


def _normalise(text):
    """Make the text simple: small letters, and decode the URL codes.

    We decode two times. Some attackers encode two times to hide.
    """
    text = str(text or "")
    for _ in range(2):
        decoded = unquote_plus(text)
        if decoded == text:
            break
        text = decoded
    return text.lower()


def check_event(event):
    """Check one request. Return (keep_it_or_not, list_of_reasons).

    The reasons are small texts like "status:404" or
    "sensitive_path:/.env". We save them with the incident. Later, if
    the AI model is not working, the backup rules also use these reasons.
    """
    path = _normalise(event.get("path"))
    query = _normalise(event.get("query"))
    user_agent = _normalise(event.get("user_agent"))
    try:
        status = int(event.get("status") or 0)
    except (TypeError, ValueError):
        status = 0

    matched = []

    if status in ALWAYS_FORWARD_STATUSES or status >= 500:
        matched.append(f"status:{status}")
    elif status >= 400:
        matched.append(f"status:{status}")

    for sensitive in SENSITIVE_PATHS:
        if sensitive in path:
            matched.append(f"sensitive_path:{sensitive}")

    # Attack words can hide in the path, the query, or the user agent.
    # So we join all three and search in one big text.
    haystack = f"{path} {query} {user_agent}"
    for signature in ATTACK_SIGNATURES:
        if signature in haystack:
            matched.append(f"signature:{signature}")

    for scanner in SCANNER_USER_AGENTS:
        if scanner in user_agent:
            matched.append(f"scanner_ua:{scanner}")

    # Remove double reasons, but keep the first order.
    matched = list(dict.fromkeys(matched))

    # If at least one reason matched, we keep this request.
    # Normal 200 and 302 requests with no reason are dropped here.
    # They never go to the AI model.
    return bool(matched), matched
