"""This file reads the settings of the project.

I did not write any secret in the code. Token, API key, webhook and
password all come from a file called .env. That file stays only on my
machine. It is not uploaded to GitHub.

When the server runs as a service, systemd reads the .env file.
When I run the server by hand, this file reads .env by itself.
So both ways work in the same way.
"""

import os
from pathlib import Path

# This is the main folder of the project (the folder where app/ lives).
PROJECT_ROOT = Path(__file__).resolve().parent.parent


def load_dotenv():
    """Read the .env file and put the values in os.environ.

    I wrote this small reader myself. I did not want one more library
    only for this small job. It can read simple lines like KEY=value.
    Empty lines and comment lines (starting with #) are skipped.
    """
    candidates = []
    if os.environ.get("SOC_ENV_FILE"):
        candidates.append(Path(os.environ["SOC_ENV_FILE"]))
    candidates.append(PROJECT_ROOT / ".env")
    candidates.append(Path.cwd() / ".env")

    for path in candidates:
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            # If a value is already set in the system, we keep that one.
            # The .env file only fills the empty places.
            os.environ.setdefault(key, value)
        break  # we read only the first .env file we find


def env(name, default=""):
    """Give me one setting. If it is empty, give the default value."""
    value = os.environ.get(name, "").strip()
    return value if value else default


def env_int(name, default):
    """Same as env(), but the answer is a number. Bad value = default."""
    try:
        return int(env(name, str(default)))
    except ValueError:
        return default
