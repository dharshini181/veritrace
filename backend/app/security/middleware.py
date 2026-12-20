"""One ASGI middleware for the API: request size limit, rate limits, sign-in, roles, organisation binding,
actor rewriting and security headers. Written as pure ASGI so it can read and replay request bodies safely."""
import json
import os
import re
from http.cookies import SimpleCookie

from .. import config
from . import context, ratelimit, store

COOKIE = "vt_session"
CSRF_HEADER = b"x-requested-with"
CSRF_VALUE = b"veritrace"
MAX_BODY = 25 * 1024 * 1024
MAX_JSON_REWRITE = 1024 * 1024
PUBLIC = {"/api/health", "/api/auth/login", "/api/auth/signup", "/api/auth/config"}
ACTOR_KEYS = ("actor", "approver", "author", "proposed_by")
HEAVY = re.compile(r"^/api/(evaluation/run|simlab/scenarios/[^/]+/run|incidents/[^/]+/(ai-brief|agent/run|reviewer-challenges)|services/[^/]+/explanation|agents/triage)$")
APPROVE = re.compile(r"^/api/incidents/[^/]+/(actions/[^/]+/(approve|reject)|regulatory/(approve|filings/[a-z_]+/submitted))$")
PUBLIC_BODY = 16 * 1024   # the public form is text only
FEED_BODY = 512 * 1024    # one batch of sign-in records (at most 2000 rows)
IP_LIMIT = 1500         # requests per minute per address (the dev server doubles requests; login has its own tighter limits)
HEAVY_LIMIT = 6         # benchmark and simulation runs per minute per user
WRITE_LIMIT = 120       # mutating requests per minute per user

HEADERS = [
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
    (b"x-frame-options", b"SAMEORIGIN"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
    (b"content-security-policy", b"default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                                 b"script-src 'self'; frame-ancestors 'self'; base-uri 'none'; form-action 'self'"),
]


def hsts() -> list:
    if os.environ.get("VERITRACE_COOKIE_SECURE", "").strip() == "1":
        return [(b"strict-transport-security", b"max-age=31536000; includeSubDomains")]
    return []


def client_ip(scope) -> str:
    """The caller's address. Only behind your own reverse proxy (VERITRACE_TRUST_PROXY=1) is X-Forwarded-For used,
    and then only the last entry, which is the one the proxy itself appended and a client cannot forge."""
    if os.environ.get("VERITRACE_TRUST_PROXY", "").strip() == "1":
        for k, v in scope["headers"]:
            if k == b"x-forwarded-for":
                last = v.decode("latin-1").split(",")[-1].strip()
                if last:
                    return last[:64]
    return (scope.get("client") or ("unknown", 0))[0]


def needed_role(method: str, path: str, role: str | None = None) -> str | None:
    """The lowest role allowed to make this request. None means any signed-in user.

    The customer portal is open to `client` logins (their own customer only). Staff use it to preview a customer, and a
    staff member who changes something there (opens a case, uploads evidence, continues without evidence) needs the
    same role as for any other change: analyst. Otherwise a read-only viewer could write through the portal."""
    if path.startswith("/api/auth/") and path != "/api/auth/login":
        return None
    if path.startswith("/api/portal/"):
        if role == "client" or method in ("GET", "HEAD", "OPTIONS"):
            return "client"
        return "analyst"
    if path.startswith("/api/admin/"):
        return "admin"
    if method in ("GET", "HEAD", "OPTIONS"):
        return "viewer"
    if method == "POST" and APPROVE.match(path):
        return "approver"
    return "analyst"


class RequestTooLarge(Exception):
    pass


class SecurityMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not scope["path"].startswith("/api"):
            await self.app(scope, receive, send)
            return
        method, path = scope["method"], scope["path"]
        ip = client_ip(scope)
        headers = {k.lower(): v for k, v in scope["headers"]}

        async def respond(status: int, detail: str, extra: list | None = None):
            body = json.dumps({"detail": detail}).encode()
            hdrs = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()), *HEADERS, *hsts(),
                    (b"cache-control", b"no-store"), *(extra or [])]
            await send({"type": "http.response.start", "status": status, "headers": hdrs})
            await send({"type": "http.response.body", "body": body})

        async def limited(key: str, limit: int, what: str, window: float = 60.0) -> bool:
            wait = ratelimit.hit(key, limit, window)
            if wait:
                await respond(429, f"Too many {what}. Try again in {int(wait)} seconds.", [(b"retry-after", str(int(wait)).encode())])
                return True
            return False

        if await limited(f"ip:{ip}", IP_LIMIT, "requests"):
            return
        try:
            cl = int(headers.get(b"content-length", b"0") or 0)
        except ValueError:
            await respond(400, "Bad Content-Length header.")
            return
        if cl > MAX_BODY:
            await respond(413, f"The request is larger than {MAX_BODY // (1024 * 1024)} MB.")
            return

        user, token_cv_user, token_cv_org = None, None, None
        is_public = path.startswith("/api/public/")
        if context.auth_enabled() and path not in PUBLIC and not is_public and method != "OPTIONS":
            cookie = SimpleCookie(headers.get(b"cookie", b"").decode("latin-1"))
            tok = cookie[COOKIE].value if COOKIE in cookie else None
            via_cookie = bool(tok)
            auth = headers.get(b"authorization", b"").decode("latin-1")
            if not tok and auth.lower().startswith("bearer "):
                tok = auth[7:].strip()
            user = store.session_user(tok) if tok else None
            if not user:
                await respond(401, "Sign in required.")
                return
            if via_cookie and method not in ("GET", "HEAD") and headers.get(CSRF_HEADER) != CSRF_VALUE:
                store.log("csrf_blocked", user["username"], user["org"], ip, f"{method} {path}")
                await respond(403, "Missing request header. Use the VERITRACE web app.")
                return
            need = needed_role(method, path, user["role"])
            if need and store.RANK[user["role"]] < store.RANK[need]:
                store.log("access_denied", user["username"], user["org"], ip, f"{method} {path} needs {need}")
                await respond(403, f"Your role ({user['role']}) cannot do this. It needs {need}.")
                return
            if method not in ("GET", "HEAD"):
                if HEAVY.match(path) and await limited(f"heavy:{user['username']}", HEAVY_LIMIT, "benchmark or simulation runs"):
                    return
                if await limited(f"write:{user['username']}", WRITE_LIMIT, "changes"):
                    return
        elif path == "/api/auth/login" and await limited(f"login:{ip}", 20, "sign-in attempts"):
            return
        elif path == "/api/auth/signup" and method == "POST" and await limited(f"signup:{ip}", 5, "sign-ups", 3600.0):
            return
        elif is_public:
            feed = path.startswith("/api/public/feed/")
            if cl > (FEED_BODY if feed else PUBLIC_BODY):
                await respond(413, "That request is too large.")
                return
            if feed:
                if await limited(f"feed:{ip}", 60, "feed batches from this address", 3600.0):
                    return
            elif method == "POST":
                if await limited(f"pubpost:{ip}", 5, "requests from this address", 3600.0):
                    return
            elif await limited(f"pubget:{ip}", 120, "lookups from this address", 3600.0):
                return

        # bind identity and organisation for everything downstream (including the audit ledger)
        if user:
            token_cv_user = context.set_user(user)
            token_cv_org = config.set_org(user["org"])

        started = False

        async def send_wrapped(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                message = dict(message)
                have = {k.lower() for k, _ in message.get("headers", [])}
                message["headers"] = list(message.get("headers", [])) + [h for h in (*HEADERS, *hsts()) if h[0] not in have]
                if b"cache-control" not in have and not path.endswith(("/report", "/report/pdf", "/report/json")):
                    message["headers"].append((b"cache-control", b"no-store"))
            await send(message)

        received = 0
        replay: list[dict] | None = None
        try:
            if user and method not in ("GET", "HEAD") and b"application/json" in headers.get(b"content-type", b""):
                if cl > MAX_JSON_REWRITE:
                    await respond(413, "The JSON body is too large.")
                    return
                chunks, more = [], True
                while more:
                    msg = await receive()
                    chunks.append(msg.get("body", b""))
                    more = msg.get("more_body", False)
                raw = b"".join(chunks)
                try:
                    data = json.loads(raw) if raw else None
                except ValueError:
                    data = None
                if isinstance(data, dict):
                    for k in ACTOR_KEYS:
                        if True:  # also fills defaults such as proposed_by, so omitting it cannot dodge the rule
                            data[k] = user["username"]  # the signed-in person, never a name the client chose
                    raw = json.dumps(data).encode()
                replay = [{"type": "http.request", "body": raw, "more_body": False}]

            async def receive_wrapped():
                nonlocal received
                if replay:
                    return replay.pop(0)
                msg = await receive()
                received += len(msg.get("body", b""))
                if received > MAX_BODY:
                    raise RequestTooLarge()
                return msg

            # query-string actor (older routes)
            if user and b"actor=" in scope.get("query_string", b""):
                from urllib.parse import parse_qsl, urlencode
                q = [(k, v) for k, v in parse_qsl(scope["query_string"].decode()) if k != "actor"] + [("actor", user["username"])]
                scope = dict(scope, query_string=urlencode(q).encode())
            try:
                await self.app(scope, receive_wrapped, send_wrapped)
            except RequestTooLarge:
                if not started:
                    await respond(413, f"The request is larger than {MAX_BODY // (1024 * 1024)} MB.")
        finally:
            if token_cv_user is not None:
                context.reset_user(token_cv_user)
                config.reset_org(token_cv_org)
