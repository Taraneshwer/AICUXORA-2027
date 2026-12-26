"""User accounts, sessions and the login gate of the local API (standard library crypto only).

`AuthMiddleware` refuses every /api request without a session unless its path is listed in
`PUBLIC_PATHS`, before the body is read, so a new route is protected by default. Route handlers
take `Owner`, the signed-in user's id, and pass it to the database, which filters on it in SQL.

Passwords, hashes and session tokens are never logged or returned.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import logging
import re
import secrets
import threading
import time
from collections.abc import Collection
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Annotated, Any, Callable, Optional

from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from starlette.exceptions import HTTPException

from api import mfa
from api.config import (
    COOKIE_SECURE,
    CORS_ALLOW_ORIGINS,
    HOSTED_LOGIN_LIMIT_ADDRESS,
    HOSTED_REGISTER_LIMIT_ADDRESS,
    HOSTED_TRUST_FORWARDED_FOR,
    REQUIRE_LOGIN,
)
from api.database import AccountStore, StoreUnavailable
from api.rate_limit import client_address, message

logger = logging.getLogger("aicuxora.auth")

COOKIE = "firmscope_session"  # holds only a random token: nothing encrypted or signed to attack
IDLE_S = 12 * 3600
ABSOLUTE_S = 7 * 24 * 3600
DEVICE_COOKIE = "firmscope_device"  # gives no access, only its own limit for failed logins
DEVICE_S = 180 * 24 * 3600
TICKET_S = 60
PUBLIC_PATHS = frozenset(
    {"/api/health", "/api/auth/me", "/api/auth/login", "/api/auth/register", "/api/auth/logout"}
)
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

DEVICE_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
USERNAME = re.compile(r"[A-Za-z0-9._-]{3,32}")
PASSWORD_MIN, PASSWORD_MAX = 10, 128
# Only passwords of 10 characters or more: anything shorter is refused by length already.
COMMON_PASSWORDS = frozenset(
    """0123456789 1234567890 12345678910 123456789a a123456789 0987654321 9876543210 1q2w3e4r5t
    1qaz2wsx3edc admin12345 admin123456 administrator changeme12 changeme123 firmscope1 firmscope12
    firmscope123 football123 iloveyou12 iloveyou123 letmein123 letmein1234 passw0rd12 passw0rd123
    password01 password10 password11 password12 password123 password1234 password12345 password123!
    q1w2e3r4t5 qwerty1234 qwerty12345 qwerty123456 qwertyuiop qwertyuiop123 welcome123 welcome1234
    abcdefghij abcd123456 abc1234567""".split()
)

_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2**15, 8, 1
_SCRYPT_MAXMEM = 64 * 1024 * 1024  # one hash needs 32 MB
# Hashing has its own two threads, so logins can use at most 64 MB and cannot block other requests.
_hash_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="password-hash")
_hash_slots = threading.BoundedSemaphore(16)  # running and waiting; more are refused


class ApiError(HTTPException):
    def __init__(self, status: int, code: str, detail: str, retry_after: Optional[int] = None) -> None:
        super().__init__(status, detail, {"Retry-After": str(retry_after)} if retry_after else None)
        self.code = code


def _too_many(retry_after: int) -> ApiError:
    return ApiError(429, "rate_limited", message(retry_after), retry_after)


_ERROR_CODES = {
    400: "bad_request",
    401: "unauthorized",
    403: "forbidden",
    404: "not_found",
    405: "method_not_allowed",
    413: "too_large",
}


async def http_error(_: Request, exc: HTTPException) -> JSONResponse:
    """Every error of the API is {"detail": string, "code": string}."""
    code = getattr(exc, "code", None) or _ERROR_CODES.get(exc.status_code, "error")
    return JSONResponse({"detail": str(exc.detail), "code": code}, exc.status_code, exc.headers)


async def validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
    """Names the field only. FastAPI's default answer repeats the input, which may be a password."""
    first = exc.errors()[0]
    field = ".".join(str(part) for part in first["loc"])
    return JSONResponse({"detail": f"{field}: {first['msg']}", "code": "invalid_request"}, 422)


# --- Passwords -------------------------------------------------------------------------------


def _scrypt(password: str, salt: bytes, n: int, r: int, p: int, length: int) -> bytes:
    # Only the password goes in, in full. Mixing in the user name or id is how a long name
    # can push the password out of the hashed input in other systems.
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, maxmem=_SCRYPT_MAXMEM, dklen=length)


def _encode_hash(salt: bytes, digest: bytes) -> str:
    fields = (base64.b64encode(salt).decode(), base64.b64encode(digest).decode())
    return "$".join(("scrypt", str(_SCRYPT_N), str(_SCRYPT_R), str(_SCRYPT_P), *fields))


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    return _encode_hash(salt, _scrypt(password, salt, _SCRYPT_N, _SCRYPT_R, _SCRYPT_P, 32))


def verify_password(password: str, stored: str) -> bool:
    _, n, r, p, salt, digest = stored.split("$")
    expected = base64.b64decode(digest)
    actual = _scrypt(password, base64.b64decode(salt), int(n), int(r), int(p), len(expected))
    return hmac.compare_digest(actual, expected)


# Checked when the account does not exist, so that this takes as long as a wrong password.
_NO_ACCOUNT = _encode_hash(bytes(16), bytes(32))


async def _in_hash_pool(work: Callable[..., Any], *args: Any) -> Any:
    if not _hash_slots.acquire(blocking=False):
        raise _too_many(2)
    job = _hash_pool.submit(work, *args)
    job.add_done_callback(lambda _: _hash_slots.release())  # also when the client has gone
    return await asyncio.wrap_future(job)


def normalise_username(username: str) -> Optional[str]:
    """Lower case, or None if not allowed.

    The raw text is checked first and must be plain ASCII. Lowering or Unicode-normalising before
    the check would turn look-alikes into real names (the Kelvin sign becomes "k").
    """
    return username.lower() if USERNAME.fullmatch(username) else None


def _check_new_password(password: str, username: str) -> None:
    problem = None
    if not PASSWORD_MIN <= len(password) <= PASSWORD_MAX:
        problem = f"Use a password of {PASSWORD_MIN} to {PASSWORD_MAX} characters."
    elif password.lower() == username:
        problem = "The password must differ from the username."
    elif password.lower() in COMMON_PASSWORDS or len(set(password)) <= 2:
        problem = "This password is too easy to guess. Choose another one."
    if problem:
        raise ApiError(422, "weak_password", problem)


# --- Limits ----------------------------------------------------------------------------------


@dataclass(frozen=True)
class AuthSettings:
    """What differs between the local API and the online scanner.

    `accounts` is called for each request and returns None if there is no account database.
    """

    accounts: Callable[[], Optional[AccountStore]]
    hosted: bool = False
    origins: Collection[str] = tuple(CORS_ALLOW_ORIGINS)
    # Deletes an account: (user id, password hash that was checked) -> done. Default: only the database.
    delete_user: Optional[Callable[[str, str], bool]] = None

    @property
    def enabled(self) -> bool:
        """The online scanner never runs without the gate; FIRMSCOPE_REQUIRE_LOGIN is for the local API."""
        return self.hosted or REQUIRE_LOGIN

    def store(self) -> AccountStore:
        store = self.accounts()
        if store is None:
            raise StoreUnavailable
        return store

    def address(self, request: Request) -> str:
        return client_address(request.scope, self.hosted and HOSTED_TRUST_FORWARDED_FOR)

    def limit(self, group: str) -> tuple[int, float]:
        return (HOSTED_LIMITS if self.hosted else LOCAL_LIMITS)[group]


# Failed logins (hits, seconds). A limit of 0 is off. Online, many visitors can share the address
# of Vercel's proxy, so the limits that contain an address are wide or off there.
LOCAL_LIMITS = {"code": (5, 300), "address": (20, 300), "pair": (5, 300), "username": (30, 300), "device": (10, 300), "register": (20, 600)}
HOSTED_LIMITS = {
    "code": (5, 300),
    "address": (HOSTED_LOGIN_LIMIT_ADDRESS, 300),
    "pair": (0, 300),
    "username": (30, 300),
    "device": (10, 300),
    "register": (HOSTED_REGISTER_LIMIT_ADDRESS, 600),
}


def _limits(settings: AuthSettings, store: AccountStore, **keys: str) -> list[tuple[str, int, float]]:
    """The active limits as (bucket, limit, window). A bucket is a keyed hash, so no address is stored."""
    return [
        (hmac.new(store.limit_key, f"{group} {key}".encode(), hashlib.sha256).hexdigest(), *settings.limit(group))
        for group, key in keys.items()
        if settings.limit(group)[0] > 0
    ]


def _count(store: AccountStore, limits: list[tuple[str, int, float]]) -> list[str]:
    wait, counted = store.count_attempt(limits, time.time()) if limits else (0, [])
    if wait:
        raise _too_many(wait)
    return counted


def _device_hash(username: str, device: str) -> str:
    """Per account, so that one browser can be known to several."""
    return _token_hash(f"{username} {device}")


async def _check_password(
    settings: AuthSettings, request: Request, username: str, password: str
) -> Optional[dict[str, str]]:
    """The account if the password is right. Unknown names cost the same time and fail the same way.

    An attempt is counted before the password is checked, so parallel guesses cannot slip through,
    and taken back if it succeeds. Failures are limited per address, per name and per pair of both.
    A browser that has signed in to this account before carries a random device cookie and has a
    limit of its own instead, so an attacker who fills the others cannot keep the real user out.
    """
    store = settings.store()
    device = _device_hash(username, request.cookies.get(DEVICE_COOKIE, ""))
    user, known = await run_in_threadpool(store.login_state, username, device, time.time() - DEVICE_S)
    if known:
        limits = _limits(settings, store, device=device)
    else:
        address = settings.address(request)
        limits = _limits(settings, store, pair=f"{username} {address}", address=address, username=username)
    counted = await run_in_threadpool(_count, store, limits)
    try:
        matches = await _in_hash_pool(verify_password, password, user["password_hash"] if user else _NO_ACCOUNT)
    except ApiError:  # too busy: no password was checked
        await run_in_threadpool(store.forget_attempts, counted)
        raise
    if user is None or not matches:
        return None
    await run_in_threadpool(store.forget_attempts, counted, limits[0][0])
    return user


async def _check_code(settings: AuthSettings, user: dict[str, str], code: str, status: int = 403) -> None:
    """The second factor, only after the right password. Nothing happens for accounts without it.

    Wrong codes are counted per account before they are checked, so neither parallel requests nor
    many addresses get more guesses. Each code works once, a recovery code too.
    """
    store = settings.store()
    secret, confirmed, _ = await run_in_threadpool(store.mfa_state, user["id"])
    if not confirmed or secret is None:
        return
    code = code.strip()
    if not code:
        raise ApiError(status, "mfa_required", "Enter the code from your authenticator app.")
    limits = _limits(settings, store, code=user["id"])
    counted = await run_in_threadpool(_count, store, limits)
    digits = code.replace(" ", "")
    step = mfa.matching_step(secret, digits, time.time())
    if step is not None:
        accepted = await run_in_threadpool(store.use_mfa_step, user["id"], step)
    else:
        accepted = await run_in_threadpool(store.use_recovery_code, user["id"], mfa.recovery_hash(user["id"], code))
    if not accepted:
        raise ApiError(status, "bad_code", "This code is wrong or was already used. Wait for the next one.")
    await run_in_threadpool(store.forget_attempts, counted, limits[0][0])


# --- Sessions and the login gate ---------------------------------------------------------------


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8", "replace")).hexdigest()


class AuthMiddleware:
    """Refuses /api requests without a session, and changes that another website could have sent."""

    def __init__(self, app: Any, settings: AuthSettings) -> None:
        self.app = app
        self.settings = settings

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        path = scope.get("path", "")
        is_api = path == "/api" or path.startswith("/api/")
        if scope["type"] == "websocket" and (is_api or not self.settings.hosted):
            await send({"type": "websocket.close", "code": 1008})  # no such route needs one
            return
        if scope["type"] != "http" or not is_api:
            await self.app(scope, receive, send)
            return
        request = Request(scope)
        try:
            await self._check(request, path)
        except ApiError as exc:
            await (await http_error(request, exc))(scope, receive, send)
            return
        except StoreUnavailable as exc:
            await (await store_error(request, exc))(scope, receive, send)
            return
        await self.app(scope, receive, send)

    async def _check(self, request: Request, path: str) -> None:
        settings = self.settings
        store = settings.accounts() if settings.enabled else None
        request.state.user = None
        token = request.cookies.get(COOKIE)
        if store and token and path != "/api/health":
            try:
                request.state.user = await run_in_threadpool(
                    store.session_user, _token_hash(token), time.time(), IDLE_S, ABSOLUTE_S
                )
            except StoreUnavailable:
                if path != "/api/auth/me":  # it reports that accounts are not available
                    raise
        if store and request.state.user is None and path not in PUBLIC_PATHS:
            raise ApiError(401, "login_required", "Sign in to continue.")
        if request.method not in SAFE_METHODS:
            origin = request.headers.get("origin")
            allowed = origin is None or "*" in settings.origins or origin in settings.origins
            if not allowed or (settings.enabled and request.headers.get("x-firmscope") != "1"):
                raise ApiError(403, "csrf", "This request did not come from the FirmScope dashboard.")


async def store_error(_: Request, exc: StoreUnavailable) -> JSONResponse:
    return JSONResponse(
        {"detail": "Accounts are not available right now. Try again later.", "code": "accounts_unavailable"}, 503
    )


def install_auth(app: FastAPI, settings: AuthSettings, dependencies: Collection[Any] = ()) -> None:
    """Add the gate, the account routes and the error answers. Call before other middleware is added."""
    app.add_middleware(AuthMiddleware, settings=settings)
    app.add_exception_handler(HTTPException, http_error)
    app.add_exception_handler(RequestValidationError, validation_error)
    app.add_exception_handler(StoreUnavailable, store_error)
    app.include_router(_auth_router(settings, list(dependencies)))


async def signed_in_user(request: Request) -> str:
    """The signed-in user's id, or a refusal. Never None."""
    user = getattr(request.state, "user", None)
    if not user:
        raise ApiError(401, "login_required", "Sign in to continue.")
    return user["id"]


async def current_owner(request: Request) -> Optional[str]:
    """For the local API: the user's id. None, meaning no filter, only when login is turned off."""
    return await signed_in_user(request) if REQUIRE_LOGIN else None


Owner = Annotated[Optional[str], Depends(current_owner)]


class Credentials(BaseModel):
    username: str
    password: str


class Login(Credentials):
    code: str = ""


class PasswordCheck(BaseModel):
    """For changes that need the password again, and the code if the account has a second factor."""

    password: str
    code: str = ""


class Code(BaseModel):
    code: str


class PasswordChange(BaseModel):
    current: str
    new: str
    code: str = ""


def _auth_router(settings: AuthSettings, dependencies: list[Any]) -> APIRouter:
    """`dependencies` guard every route except /me."""

    def enabled() -> None:
        if not settings.enabled:
            raise ApiError(409, "login_disabled", "Accounts are turned off on this server.")
        settings.store()

    router = APIRouter(prefix="/api/auth", tags=["accounts"])
    guarded = [*dependencies, Depends(enabled)]

    def cookie_flags(request: Request) -> dict[str, Any]:
        secure = request.url.scheme == "https" if COOKIE_SECURE is None else COOKIE_SECURE
        return {"path": "/", "secure": settings.hosted or secure, "httponly": True, "samesite": "strict"}

    async def signed_in(request: Request, user: dict[str, str], password_hash: str, status: int) -> JSONResponse:
        """Always a new session; the one the browser had before is ended."""
        store, now = settings.store(), time.time()
        token = secrets.token_urlsafe(32)
        device = request.cookies.get(DEVICE_COOKIE) or ""
        if not DEVICE_TOKEN.fullmatch(device):
            device = secrets.token_urlsafe(32)

        def save() -> bool:
            store.delete_expired(now, IDLE_S, ABSOLUTE_S, DEVICE_S)
            previous = _token_hash(request.cookies.get(COOKIE, ""))
            return store.create_session(
                user["id"], password_hash, _token_hash(token), now, previous, _device_hash(user["username"], device)
            )

        if not await run_in_threadpool(save):  # the password was changed during this login
            raise ApiError(401, "bad_credentials", "Wrong username or password.")
        response = JSONResponse({"user": {"id": user["id"], "username": user["username"]}}, status)
        response.set_cookie(COOKIE, token, max_age=ABSOLUTE_S, **cookie_flags(request))
        response.set_cookie(DEVICE_COOKIE, device, max_age=DEVICE_S, **cookie_flags(request))
        return response

    @router.get("/me")
    async def me(request: Request) -> dict[str, Any]:
        available = settings.enabled
        if settings.hosted:
            try:
                if request.state.user is None:
                    await run_in_threadpool(settings.store().ping)
            except StoreUnavailable:
                available = False
        return {
            "login_required": settings.enabled and not settings.hosted,
            "accounts": available,
            "user": request.state.user,
        }

    @router.post("/register", status_code=201, dependencies=guarded)
    async def register(body: Credentials, request: Request) -> JSONResponse:
        store = settings.store()
        username = normalise_username(body.username)
        if username is None:
            raise ApiError(
                422, "invalid_username", "Use 3 to 32 characters for the username: letters a-z, digits, dot, _ and -."
            )
        _check_new_password(body.password, username)
        await run_in_threadpool(_count, store, _limits(settings, store, register=settings.address(request)))
        password_hash = await _in_hash_pool(hash_password, body.password)
        user = await run_in_threadpool(store.create_user, username, password_hash)
        if user is None:
            raise ApiError(409, "username_taken", "This username is taken.")
        logger.info("Account %s created", user["id"])
        return await signed_in(request, user, password_hash, 201)

    @router.post("/login", dependencies=guarded)
    async def login(body: Login, request: Request) -> JSONResponse:
        user = await _check_password(settings, request, normalise_username(body.username) or "", body.password)
        if user is None:
            raise ApiError(401, "bad_credentials", "Wrong username or password.")
        await _check_code(settings, user, body.code, 401)
        return await signed_in(request, user, user["password_hash"], 200)

    @router.post("/logout", dependencies=guarded)
    async def logout(request: Request) -> JSONResponse:
        token = request.cookies.get(COOKIE)
        if token:
            await run_in_threadpool(settings.store().delete_session, _token_hash(token))
        response = JSONResponse({"ok": True})
        response.delete_cookie(COOKIE, **cookie_flags(request))
        return response

    @router.post("/password", dependencies=[*guarded, Depends(signed_in_user)])
    async def change_password(body: PasswordChange, request: Request) -> dict[str, bool]:
        username = request.state.user["username"]
        _check_new_password(body.new, username)
        # 403, not 401: the session is still valid, only the typed password is wrong.
        wrong = ApiError(403, "bad_credentials", "The current password is wrong.")
        user = await _check_password(settings, request, username, body.current)
        if user is None:
            raise wrong
        await _check_code(settings, user, body.code)
        new_hash = await _in_hash_pool(hash_password, body.new)
        keep = _token_hash(request.cookies[COOKIE])
        if not await run_in_threadpool(
            settings.store().change_password, user["id"], user["password_hash"], new_hash, keep
        ):
            raise wrong
        return {"ok": True}

    @router.delete("/account", dependencies=[*guarded, Depends(signed_in_user)])
    async def delete_account(body: PasswordCheck, request: Request) -> JSONResponse:
        user = await _check_password(settings, request, request.state.user["username"], body.password)
        if user is not None:
            await _check_code(settings, user, body.code)
        delete = settings.delete_user or settings.store().delete_user
        if user is None or not await run_in_threadpool(delete, user["id"], user["password_hash"]):
            raise ApiError(401, "bad_credentials", "The password is wrong.")
        logger.info("Account %s deleted", user["id"])
        response = JSONResponse({"ok": True})
        for cookie in (COOKIE, DEVICE_COOKIE):
            response.delete_cookie(cookie, **cookie_flags(request))
        return response

    async def confirmed_user(body: PasswordCheck, request: Request) -> dict[str, str]:
        user = await _check_password(settings, request, request.state.user["username"], body.password)
        if user is None:
            raise ApiError(403, "bad_credentials", "The password is wrong.")
        await _check_code(settings, user, body.code)
        return user

    @router.get("/mfa", dependencies=guarded)
    async def mfa_status(user_id: Annotated[str, Depends(signed_in_user)]) -> dict[str, Any]:
        _, enabled_now, left = await run_in_threadpool(settings.store().mfa_state, user_id)
        return {"enabled": enabled_now, "recovery_codes_left": left}

    @router.post("/mfa/setup", dependencies=[*guarded, Depends(signed_in_user)])
    async def mfa_setup(body: PasswordCheck, request: Request) -> dict[str, str]:
        """A new secret. It has no effect until a code from the app confirms it."""
        user = await confirmed_user(body, request)
        secret = mfa.new_secret()
        if not await run_in_threadpool(settings.store().start_mfa, user["id"], secret):
            raise ApiError(409, "mfa_enabled", "Two-step sign-in is already on.")
        return {"secret": secret, "uri": mfa.setup_uri(secret, user["username"])}

    @router.post("/mfa/enable", dependencies=guarded)
    async def mfa_enable(body: Code, request: Request, user_id: Annotated[str, Depends(signed_in_user)]) -> dict[str, Any]:
        store = settings.store()
        secret, already, _ = await run_in_threadpool(store.mfa_state, user_id)
        if already or secret is None:
            raise ApiError(409, "mfa_not_started", "Start the setup again.")
        limits = _limits(settings, store, code=user_id)
        counted = await run_in_threadpool(_count, store, limits)
        step = mfa.matching_step(secret, body.code.replace(" ", ""), time.time())
        if step is None:
            raise ApiError(403, "bad_code", "This code is wrong. Check the time on your phone and try the next one.")
        codes = mfa.new_recovery_codes()
        hashes = [mfa.recovery_hash(user_id, code) for code in codes]
        keep = _token_hash(request.cookies[COOKIE])
        if not await run_in_threadpool(store.confirm_mfa, user_id, secret, step, hashes, keep):
            raise ApiError(409, "mfa_not_started", "Start the setup again.")
        await run_in_threadpool(store.forget_attempts, counted, limits[0][0])
        logger.info("Account %s turned on two-step sign-in", user_id)
        return {"recovery_codes": codes}

    @router.post("/mfa/disable", dependencies=[*guarded, Depends(signed_in_user)])
    async def mfa_disable(body: PasswordCheck, request: Request) -> dict[str, bool]:
        user = await confirmed_user(body, request)
        await run_in_threadpool(settings.store().stop_mfa, user["id"])
        logger.info("Account %s turned off two-step sign-in", user["id"])
        return {"ok": True}

    if settings.hosted:

        @router.post("/ticket", dependencies=guarded)
        async def ticket(user_id: Annotated[str, Depends(signed_in_user)]) -> dict[str, str]:
            """A single-use ticket for the WebSocket, which is on another address and gets no cookie."""
            token, now = secrets.token_urlsafe(32), time.time()
            await run_in_threadpool(settings.store().create_ticket, _token_hash(token), user_id, now, now + TICKET_S)
            return {"ticket": token}

    return router


def use_ticket(store: AccountStore, ticket: Any) -> Optional[str]:
    """The user id of a valid ticket, which cannot be used again."""
    return store.use_ticket(_token_hash(ticket), time.time()) if isinstance(ticket, str) else None
