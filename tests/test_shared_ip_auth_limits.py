from fastapi import HTTPException
from starlette.requests import Request

from conftest import delivered_code
from rate_limit import limit_request


def same_socket_request():
    return Request({
        "type": "http",
        "method": "POST",
        "path": "/auth/register",
        "headers": [],
        "client": ("school-nat", 42000),
        "server": ("api", 443),
        "scheme": "https",
        "query_string": b"",
    })


def test_email_account_limits_do_not_block_other_students_on_same_ip():
    request = same_socket_request()
    scope = "shared-ip-auth-regression"

    # Each student has an independent per-email bucket even though their
    # requests arrive from the same school NAT and the IP ceiling is disabled.
    limit_request(request, scope, "student-one@example.test", limit=1, window=60, ip_limit=0)
    limit_request(request, scope, "student-two@example.test", limit=1, window=60, ip_limit=0)

    # The individual account still has its own limit.
    try:
        limit_request(request, scope, "student-one@example.test", limit=1, window=60, ip_limit=0)
    except HTTPException as exc:
        assert exc.status_code == 429
    else:
        raise AssertionError("the first student's own account limit should still apply")


def test_auth_flows_carry_only_the_chosen_identifier_limiters(client, monkeypatch):
    """The chosen identifier-keyed limiters guard these flows, nothing else.

    Policy: four daily download allowances plus ip_limit=0 limiters on
    login, verification-code send/verify, password-reset send/attempts, and
    the admin settings PATCH (owner-keyed). This walk records exactly the
    chosen scopes in order. A correct reset code records none on purpose:
    match-first means no limiter can ever refuse the legitimate owner.
    """
    import routers.auth as auth_router

    observed = []

    def record(_request, scope, _identifier="", **kwargs):
        observed.append(scope)

    monkeypatch.setattr(auth_router, "limit_request", record)

    registered = client.post("/auth/register", json={
        "name": "Shared IP Student",
        "email": "shared-ip-student@gmail.com",
        "password": "student-pass-1",
    })
    assert registered.status_code == 201

    from database import SessionLocal
    from models import User

    db = SessionLocal()
    user = db.query(User).filter_by(email="shared-ip-student@gmail.com").first()
    db.close()

    assert client.post("/auth/resend", json={"email": "shared-ip-student@gmail.com"}).status_code == 200
    verification_code = delivered_code(user.email)

    assert client.post("/auth/verify", json={
        "email": "shared-ip-student@gmail.com", "code": verification_code,
    }).status_code == 200
    assert client.post("/auth/login", data={
        "email": "shared-ip-student@gmail.com", "password": "student-pass-1",
    }).status_code == 200
    assert client.post("/auth/forgot-password", json={
        "email": "shared-ip-student@gmail.com",
    }).status_code == 200

    reset_code = delivered_code(user.email)
    assert client.post("/auth/reset-password", json={
        "email": "shared-ip-student@gmail.com",
        "code": reset_code,
        "new_password": "student-pass-2",
    }).status_code == 200

    assert observed == [
        "auth-resend-burst", "auth-resend-hourly",  # resend
        "auth-verify",                              # verify
        "auth-login",                               # login
        "auth-forgot",                              # forgot-password
        # reset-password with the correct code: deliberately unthrottled
    ]


def test_no_route_keeps_a_shared_ip_ceiling():
    """H5-2: production has no trustworthy client IP, so an IP bucket is a
    site-wide kill switch — one account could 429 the library for a whole school.

    This is a source-level guard on purpose: proving it behaviourally needs
    thousands of requests, and the invariant ("no route passes an IP limit")
    is exactly what a future edit would break.
    """
    import pathlib
    import re

    offenders = []
    for path in pathlib.Path("routers").glob("*.py"):
        for lineno, line in enumerate(path.read_text().splitlines(), 1):
            # limit_request(..., ip_limit=<n>) with n other than 0 (or omitted).
            for _match in re.finditer(r"limit_request\(", line):
                ip_match = re.search(r"ip_limit\s*=\s*(\d+)", line)
                if ip_match and ip_match.group(1) != "0":
                    offenders.append(f"{path}:{lineno}: {line.strip()}")
                elif ip_match is None and "limit_request(" in line and "def " not in line:
                    offenders.append(f"{path}:{lineno}: missing ip_limit=0: {line.strip()}")
    assert not offenders, "routes with a shared-IP bucket:\n" + "\n".join(offenders)


def test_the_only_rate_limits_in_the_codebase_are_the_ones_we_chose():
    """Lock the policy: four daily allowances + the chosen identifier-keyed
    limiters (login, code send/verify, reset send/attempts, admin settings),
    nothing else, and never an IP bucket.

    This is a source-level guard so a future change cannot quietly reintroduce a
    per-minute cap somewhere and call it hardening. If a limit is genuinely
    wanted, this test failing is the prompt to come and change the policy here
    on purpose — as happened for the admin settings limiter, which the frozen
    frontend contract (MUST #38) requires: owner-keyed, ip_limit=0, 60/min.
    """
    import pathlib
    import re

    root = pathlib.Path(__file__).resolve().parent.parent
    pattern = re.compile(r'limit_request\(\s*request,\s*"([a-z0-9-]+)"')
    found = {}
    for path in root.glob("routers/*.py"):
        for scope in pattern.findall(path.read_text()):
            found.setdefault(scope, set()).add(path.name)

    assert found == {
        "auth-login": {"auth.py"},
        "auth-resend-burst": {"auth.py"},
        "auth-resend-hourly": {"auth.py"},
        "auth-verify": {"auth.py"},
        "auth-forgot": {"auth.py"},
        "auth-reset": {"auth.py"},
        "admin": {"admin.py"},
    }

    # And the four daily allowances are still the only download quota. The test
    # env sets smaller numbers for speed, so assert the *defaults* in config.py
    # rather than the overridden settings object.
    import re as _re

    config_source = (root / "config.py").read_text()
    defaults = dict(
        _re.findall(r"(daily_(?:paper|book|notes|marking_keys)_limit):\s*int\s*=\s*(\d+)", config_source)
    )
    assert defaults == {
        "daily_paper_limit": "10",
        "daily_book_limit": "3",
        "daily_notes_limit": "3",
        "daily_marking_keys_limit": "10",
    }
