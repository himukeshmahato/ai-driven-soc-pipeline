# Django Middleware for SOC Pipeline

This is the website-side part of my SOC pipeline.

SOC server alone cannot see my website traffic. This small
middleware sits inside my Django website and sends one log for
every request to the SOC server. Then SOC server checks if the
request is normal or an attack.

```
Visitor -> Django website (this middleware) -> SOC server -> Discord alert
```

## Why I made it like this

- **Website never becomes slow.** Logs go in a small queue and
  one background thread sends them. Visitor does not wait.
- **Website never breaks.** If SOC server is down or sleeping,
  log is dropped silently. Website works normally.
- **No extra library needed.** Only Python standard library
  (`urllib`, `queue`, `threading`) and Django settings.
- **Easy to turn off.** Remove environment variables and
  middleware does nothing.

## How to add in your Django project

1. Copy `soc_middleware.py` into your Django app folder.
   In my project it is inside `writing` app.

2. In `settings.py`, read two environment variables:

   ```python
   import os

   SOC_INGEST_URL = os.environ.get("SOC_INGEST_URL", "")
   SOC_TOKEN = os.environ.get("SOC_TOKEN", "")
   ```

3. Add middleware in `MIDDLEWARE` list in `settings.py`.
   Keep it at the **top** of the list, so it also logs
   404 pages and redirects:

   ```python
   MIDDLEWARE = [
       "writing.soc_middleware.SocLogMiddleware",
       # ... other middleware below
   ]
   ```

   Change `writing` to your app name.

4. In hosting dashboard (I use Render), set environment
   variables:

   ```
   SOC_INGEST_URL=https://your-soc-server-url/ingest
   SOC_TOKEN=your-secret-token
   ```

   `SOC_TOKEN` must be same token which SOC server has in
   its `.env` file. Never write real token in code or GitHub.

5. Deploy website. Open some pages. Then check SOC dashboard.
   Suspicious requests like 404 probing will come as incidents.

## What log is sent

One small JSON for every request:

- visitor IP address
- request method (GET, POST, etc.)
- page path with query
- status code (200, 404, 500, etc.)
- browser user agent
- referer page
- time in UTC
- source website name

Password, form data, cookies - these are **not** sent.
Only these simple fields are sent.

## Small notes from my experience

- Successful static files (CSS, JS) are skipped. They are
  only noise for security checking.
- Queue size is 500. If SOC machine sleeps for long time,
  old logs drop. This is okay for my small website.
- Real visitor IP is taken from `CF-Connecting-IP` or
  `X-Forwarded-For` header, because website is behind proxy.
- In my live project, this middleware is in my IELTS website
  repo and SOC server is in this repo. Both together complete
  the full pipeline.
