import os
import uvicorn

from main import app  # noqa: F401 — re-exported so `python app.py` or `uvicorn app:app` both work
from config import settings

if __name__ == "__main__":
    # Most hosts (Koyeb included) set PORT themselves and route traffic to
    # it, so that's read first. KataBump's allocation forwards a fixed port
    # straight through with no PORT env var — 20208 stays as the fallback
    # for that case (update it if that allocation ever changes).
    port = int(os.environ.get("PORT", 20208))
    uvicorn.run(
        "main:app",
        host="0.0.0.0",  # nosec B104 — required for inbound container traffic
        port=port,
        workers=1,             # >1 worker duplicates the whole process RAM
        access_log=False,      # real CPU savings under load
        # No concurrency ceiling. `limit_concurrency` answers 503 as soon as the
        # count is reached, which during a class signing up or a burst of
        # downloads toggles between real work and "service unavailable". The
        # download bytes never touch this process (they go through the Worker),
        # so the load here is small JSON; the OS and the host's memory limits are
        # the right bound, not a 503 switch.
        limit_concurrency=None,
        # A dropped keep-alive connection makes the next request pay a fresh TCP
        # and TLS handshake, which on a slow mobile link is felt as a hang.
        timeout_keep_alive=75,
        proxy_headers=True,
        forwarded_allow_ips=settings.forwarded_allow_ips,
    )
