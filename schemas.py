from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from email_identity import is_gmail_address

# bcrypt only reads 72 bytes. Anything longer is accepted today but its tail is
# ignored, so "same first 72 bytes" + anything authenticates. Bounds are on
# UTF-8 bytes, not characters, because that is the limit bcrypt actually applies.
BCRYPT_MAX_PASSWORD_BYTES = 72


def _password_bytes_within_limit(value: str) -> str:
    if len(value.encode("utf-8")) > BCRYPT_MAX_PASSWORD_BYTES:
        raise ValueError(
            f"Password must be at most {BCRYPT_MAX_PASSWORD_BYTES} bytes "
            "(use a shorter password or fewer accented characters)"
        )
    return value


class UserRegister(BaseModel):
    """Registration is Gmail-only because verification uses Gmail SMTP.

    Relax this policy only after SMTP deliverability to other providers has
    been tested and confirmed.
    """

    name: str = Field(min_length=1, max_length=100)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)

    @field_validator("password")
    @classmethod
    def password_fits_bcrypt(cls, v: str) -> str:
        return _password_bytes_within_limit(v)

    @field_validator("email")
    @classmethod
    def gmail_only(cls, v: str) -> str:
        # googlemail.com is the same mailbox as gmail.com; accepting only one
        # spelling rejected legitimate Google identities for no reason.
        if not is_gmail_address(v):
            raise ValueError("Only Gmail addresses are supported")
        return v


class RegisterOut(BaseModel):
    message: str
    email: str


class VerifyCode(BaseModel):
    email: EmailStr
    code: str = Field(min_length=6, max_length=6, pattern=r"^\d{6}$")


class ResendCode(BaseModel):
    email: EmailStr


class UpdateName(BaseModel):
    name: str = Field(min_length=1, max_length=100)


class ForgotPassword(BaseModel):
    email: EmailStr


class ResetPassword(BaseModel):
    email: EmailStr
    code: str = Field(min_length=6, max_length=6, pattern=r"^\d{6}$")
    new_password: str = Field(min_length=8, max_length=128)

    @field_validator("new_password")
    @classmethod
    def password_fits_bcrypt(cls, v: str) -> str:
        return _password_bytes_within_limit(v)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str | None = None
    email: str | None = None
    is_verified: bool
    created_at: datetime


class GoogleCredential(BaseModel):
    credential: str = Field(min_length=1, max_length=16384)
    totp_code: str = Field(default="", max_length=6)


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"
    # Server-authoritative session timing (AU09): clients schedule their
    # refresh from refresh_after_seconds instead of guessing a fraction
    # of the token lifetime, which diverged from the server threshold.
    expires_in: int = 0
    refresh_after_seconds: int = 0


class QuotaOut(BaseModel):
    papers_downloaded_today: int
    papers_limit: int
    papers_left: int
    books_downloaded_today: int
    books_limit: int
    books_left: int
    notes_downloaded_today: int
    notes_limit: int
    notes_left: int
    marking_keys_downloaded_today: int
    marking_keys_limit: int
    marking_keys_left: int


class PaperOut(BaseModel):
    id: str
    name: str
    category: str | None = None
    size_bytes: int | None = None
    # No download_url here on purpose: a permanent link in this list would
    # let anyone bypass the quota by copying it from the network tab.
    # Get a short-lived, quota-checked link from POST /drive/download/{id}.


class FeaturedOut(BaseModel):
    """One admin-curated featured resource, resolved for the home landing."""

    id: str
    name: str
    section: str
    category: str | None = None
    size_bytes: int | None = None


class HomeSummaryOut(BaseModel):
    """Landing-page summary: per-section material counts + resolved featured.

    Counts are PDF shelf counts, identical to what /drive/papers lists under
    the same section, so the numbers on the home cards agree with the shelf.
    Sections that could not be loaded are simply absent from `sections`
    rather than reported as 0 -- an outage is not a library with nothing in it.
    """

    sections: dict[str, int]
    featured: list[FeaturedOut]


class DownloadUrlOut(BaseModel):
    download_id: int  # quoted back by the proxy in X-Download-Ticket
    url: str
    expires_in: int
    quota: QuotaOut


class ClaimOut(BaseModel):
    """Result of spending one allowance unit for a download that is starting."""

    download_id: int
    charged: bool      # False when this ticket was already paid for
    quota: QuotaOut | None = None
