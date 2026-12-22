import time

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

from gateway import auth

TEAM = "https://myteam.cloudflareaccess.com"
AUD = "aud-tag-123"

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def make_token(key=KEY, **overrides):
    now = int(time.time())
    claims = {"aud": [AUD], "iss": TEAM, "iat": now, "exp": now + 300, "email": "me@example.org"}
    claims.update(overrides)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, key, algorithm="RS256")


async def ok(request):
    return JSONResponse({"ok": True, "email": request.scope.get("state", {}).get("access_claims", {}).get("email")})


inner = Starlette(routes=[Route("/mcp", ok, methods=["GET", "POST"]), Route("/health", ok)])


def client(**kw):
    kw.setdefault("allowed_emails", ())
    app = auth.CloudflareAccessAuth(inner, TEAM, [AUD], key_resolver=lambda _t: KEY.public_key(), **kw)
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gw")


@pytest.mark.anyio
async def test_valid_token_passes():
    async with client() as c:
        r = await c.post("/mcp", headers={"Cf-Access-Jwt-Assertion": make_token()})
    assert r.status_code == 200
    assert r.json()["email"] == "me@example.org"


@pytest.mark.anyio
async def test_missing_token_401():
    async with client() as c:
        r = await c.post("/mcp", headers={"Authorization": "Bearer whatever"})
    assert r.status_code == 401


@pytest.mark.anyio
async def test_health_open():
    async with client() as c:
        r = await c.get("/health")
    assert r.status_code == 200


@pytest.mark.anyio
@pytest.mark.parametrize("token", [
    lambda: make_token(key=OTHER_KEY),                 # forged signature
    lambda: make_token(aud=["another-app"]),           # other Access application
    lambda: make_token(iss="https://evil.cloudflareaccess.com"),
    lambda: make_token(exp=int(time.time()) - 3600),   # expired
    lambda: make_token(exp=None),                      # no expiry
    lambda: "not-a-jwt",
])
async def test_bad_tokens_403(token):
    async with client() as c:
        r = await c.post("/mcp", headers={"Cf-Access-Jwt-Assertion": token()})
    assert r.status_code == 403


@pytest.mark.anyio
async def test_hs256_with_public_key_refused():
    # Algorithm confusion: only RS256 is accepted.
    token = jwt.encode({"aud": AUD, "iss": TEAM, "iat": int(time.time()), "exp": int(time.time()) + 60},
                       "secret", algorithm="HS256")
    async with client() as c:
        r = await c.post("/mcp", headers={"Cf-Access-Jwt-Assertion": token})
    assert r.status_code == 403


@pytest.mark.anyio
async def test_email_allowlist():
    async with client(allowed_emails=["Me@Example.org"]) as c:
        good = await c.post("/mcp", headers={"Cf-Access-Jwt-Assertion": make_token()})
        bad = await c.post("/mcp", headers={"Cf-Access-Jwt-Assertion": make_token(email="x@example.org")})
        none = await c.post("/mcp", headers={"Cf-Access-Jwt-Assertion": make_token(email=None)})
    assert (good.status_code, bad.status_code, none.status_code) == (200, 403, 403)


@pytest.mark.parametrize("raw", ["myteam", "myteam.cloudflareaccess.com", "https://myteam.cloudflareaccess.com/"])
def test_normalize_team_domain(raw):
    assert auth.normalize_team_domain(raw) == TEAM


def test_wrap_modes():
    env = {"GATEWAY_TOKEN": "t", "CF_ACCESS_TEAM_DOMAIN": "myteam", "CF_ACCESS_AUD": AUD,
           "CF_ACCESS_ALLOWED_EMAILS": "a@x.org, b@x.org"}
    assert isinstance(auth.wrap(inner, {"auth_token_env": "GATEWAY_TOKEN"}, env), auth.BearerAuth)
    assert auth.wrap(inner, {}, {}) is inner
    cf = auth.wrap(inner, {"auth": {"mode": "cloudflare_access"}}, env)
    assert isinstance(cf, auth.CloudflareAccessAuth)
    assert cf.issuer == TEAM and cf.audiences == [AUD] and cf.allowed_emails == {"a@x.org", "b@x.org"}
    with pytest.raises(SystemExit):
        auth.wrap(inner, {"auth": {"mode": "cloudflare_access"}}, {})
    with pytest.raises(SystemExit):
        auth.wrap(inner, {"auth": {"mode": "bogus"}}, env)


@pytest.fixture
def anyio_backend():
    return "asyncio"
