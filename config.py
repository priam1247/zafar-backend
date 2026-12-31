import logging
from typing import Any
from urllib.parse import urlsplit

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger(__name__)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env")

    # No default on purpose: an unset JWT_SECRET_KEY should fail startup
    # loudly, not silently fall back to a committed value everyone can read.
    jwt_secret_key: str
    jwt_algorithm: str = "HS256"
    # 12 hours, not 7 days. A bearer token is valid until it expires and cannot
    # be withdrawn individually; the frontend keeps the session alive by calling
    # POST /auth/refresh while the app is open, so a real session renews itself
    # without a week-long credential sitting in localStorage on a shared lab PC.
    jwt_expire_minutes: int = 720
    # A token may be renewed only during its last third of its life, so a leaked
    # token cannot be refreshed into a permanently fresh one.
    jwt_refresh_after_minutes: int = 480
    # Self-service account deletion (DELETE /auth/me) completes this many
    # days after the request; signing in during the window cancels it.
    deletion_grace_days: int = 7

    # "d1" = Cloudflare D1, sqlite:///path/to/file.db = local SQLite, or Postgres.
    database_url: str = "sqlite:///./zafar.db"

    cloudflare_account_id: str = ""
    d1_database_id: str = ""
    cloudflare_api_token: str = ""

    # OAuth web client ID used to validate Google Identity Services ID tokens.
    # Empty disables Google sign-in until configured in the deployment environment.
    google_client_id: str = ""

    daily_paper_limit: int = 10
    daily_book_limit: int = 3
    daily_notes_limit: int = 3
    daily_marking_keys_limit: int = 10
    # Gmail's own ceiling for a Workspace/personal account is ~500/day, so this
    # has to exist or sends start failing at Google with a confusing SMTP error
    # instead of a clear one. At the ceiling, code sends stop (503
    # email_delivery_failed) instead of hammering Gmail past its limit while
    # the counter freezes — the counter must never under-report real sends.
    email_daily_limit: int = 500
    email_daily_warn_threshold: int = 400

    # Operational settings
    api_docs_enabled: bool = False
    forwarded_allow_ips: str = "127.0.0.1"

    # The library source: Drime. Credentials are set in deployment secrets.
    drime_api_key: str = ""
    drime_api_url: str = "https://app.drime.cloud/api/v1"
    # The Drime account that replaced Google Drive holds everything under one
    # root folder, "troy website", containing Primary / Past Papers / Notes /
    # Marking Keys / Books. Past Papers and Marking Keys each hold the MSCE
    # and JCE subfolders. The *_folder_names below are matched against the
    # children of this root.
    drime_root_folder_id: str = "1476647325"
    drime_workspace_id: int = 0
    drime_papers_folder_names: str = "Past Papers"
    drime_primary_folder_names: str = "Primary"
    drime_books_folder_names: str = "Books"
    drime_notes_folder_names: str = "Notes"
    drime_marking_keys_folder_names: str = "Marking Keys,Marking Schemes"

    # Second Drime account ("secondary school BOOKS", the account the panel
    # downloader has always fetched from). The library spans both accounts:
    # listings merge the two, and downloads/thumbnails try each account's key
    # until one serves the file. Leave drime2_api_key empty to disable the
    # second account. API URL and workspace are shared with the first account.
    drime2_api_key: str = ""
    drime2_root_folder_id: str = "1016158780"
    drime2_papers_folder_names: str = "Mock,MANEB"
    drime2_primary_folder_names: str = "Primary"
    drime2_books_folder_names: str = "Books"
    drime2_notes_folder_names: str = "Notes"
    drime2_marking_keys_folder_names: str = "Marking Keys,Marking Schemes"

    # Absolute, public HTTPS origin this API is reached at, e.g.
    # https://bloody-brigitta-ahzafar-de9b1709.koyeb.app. Used to build links the
    # browser must follow (admin CSV exports). Left blank, the app falls back to
    # request.base_url — which behind Koyeb's mesh resolves to *http*, because
    # uvicorn only honours X-Forwarded-Proto from a peer in FORWARDED_ALLOW_IPS.
    public_base_url: str = ""

    # Base for Drime downloads: the download Worker (cloudflare-worker/
    # download-proxy/), which proxies signed Drime links to the panel
    # downloader that serves the bytes. Required: without it the app refuses
    # to start rather than minting links that go nowhere.
    drime_proxy_base_url: str = ""
    download_signing_secret: str = ""
    # Long on purpose. The signed URL is also the *resume* handle: a student whose
    # connection drops mid-file asks for the next byte range with the same URL.
    # A 5-minute lifetime made an interrupted 20MB textbook unrecoverable, which
    # is the single biggest cause of failed downloads on mobile networks.
    download_link_ttl_seconds: int = 86_400

    # Admin CSV export links are signed with their own key, derived from
    # JWT_SECRET_KEY when not set explicitly. Reusing DOWNLOAD_SIGNING_SECRET
    # (the previous behaviour) meant the download Worker held the same key that
    # mints admin export URLs — one key, two very different powers.
    export_signing_secret: str = ""
    export_link_ttl_seconds: int = 300
    library_cache_ttl_seconds: int = 21600  # 6 hours
    # Panel library feed: when set, shelf listings are mapped from the
    # panel downloader's snapshot (scanned on the panel's hardware)
    # instead of walking Drime from this host. Empty = direct walks.
    panel_library_feed_url: str = ""

    smtp_host: str = "smtp.gmail.com"
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_pass: str = ""

    # Stored as CSV because the env contract is comma-separated; the public
    # allowed_origins property exposes the normalized list used by CORS.
    allowed_origins_csv: str = Field(
        default="https://studymw.netlibrary.dpdns.org",
        validation_alias="ALLOWED_ORIGINS",
    )

    @field_validator("forwarded_allow_ips")
    @classmethod
    def reject_untrusted_proxy_wildcard(cls, value: str) -> str:
        if any(part.strip() == "*" for part in value.split(",")):
            raise ValueError("FORWARDED_ALLOW_IPS must list trusted proxy IPs; wildcard is unsafe")
        return value

    @property
    def allowed_origins(self) -> list[str]:
        origins = [origin.strip().rstrip("/") for origin in self.allowed_origins_csv.split(",") if origin.strip()]
        if not origins:
            raise ValueError("ALLOWED_ORIGINS must contain at least one origin")
        for origin in origins:
            parsed = urlsplit(origin)
            local_http = parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1", "::1"}
            if (
                "*" in origin
                or (parsed.scheme != "https" and not local_http)
                or not parsed.netloc
                or parsed.username is not None
                or parsed.password is not None
                or parsed.path
                or parsed.query
                or parsed.fragment
            ):
                raise ValueError("ALLOWED_ORIGINS must contain exact HTTPS origins (HTTP is allowed only for localhost)")
            try:
                _ = parsed.port
            except ValueError as exc:
                raise ValueError("ALLOWED_ORIGINS contains an invalid port") from exc
        return origins

    @model_validator(mode="before")
    @classmethod
    def report_all_missing_required_settings(cls, values: Any) -> Any:
        values = values if isinstance(values, dict) else {}
        required_fields = {
            "JWT_SECRET_KEY": "jwt_secret_key",
            "DRIME_PROXY_BASE_URL": "drime_proxy_base_url",
            "DOWNLOAD_SIGNING_SECRET": "download_signing_secret",
            "SMTP_USER": "smtp_user",
            "SMTP_PASS": "smtp_pass",
        }
        missing = [
            name for name, field in required_fields.items()
            if values.get(field) is None or not str(values.get(field)).strip()
        ]
        if missing:
            # Names go to the server log for the operator; the exception text
            # stays generic so it can never be echoed to a caller. (This message
            # is raised while the process starts, but a caught-and-serialised
            # Settings error is a real path in some deployments.)
            logger.error(
                "Missing required settings: %s", ", ".join(sorted(missing))
            )
            raise ValueError(
                "The service is misconfigured: required settings are not set"
            )
        return values


settings = Settings()
