"""ZFabric named query client.

Handles JWT auth → OAuth2 token → GraphQL queryExecPassthrough.
Wraps the same auth flow as named_query_runner.py but as an async
service callable from MCP tools.

Config comes from .env / settings — private key path, client_id, kid, etc.
"""
from __future__ import annotations
import json, logging, time, uuid
from pathlib import Path
from typing import Any
import httpx, jwt
from backend.core.config import settings

logger = logging.getLogger(__name__)

# Cached token
_token_cache: dict[str, Any] = {"token": None, "expires_at": 0}


def _build_assertion() -> str:
    """Build a signed JWT client assertion for the OAuth2 token exchange."""
    key_path = Path(settings.zfabric_private_key_path)
    if not key_path.exists():
        raise FileNotFoundError(f"ZFabric private key not found: {key_path}")
    private_key = key_path.read_bytes()
    now = int(time.time())
    payload = {
        "iss": settings.zfabric_client_id,
        "sub": settings.zfabric_client_id,
        "aud": settings.zfabric_audience_jwt,
        "iat": now,
        "exp": now + 180,
        "jti": str(uuid.uuid4()),
    }
    headers = {"alg": "RS256", "typ": "JWT", "kid": settings.zfabric_kid}
    return jwt.encode(payload, private_key, algorithm="RS256", headers=headers)


async def _get_access_token() -> str:
    """Get a cached or fresh OAuth2 access token."""
    now = time.time()
    if _token_cache["token"] and _token_cache["expires_at"] > now + 60:
        return _token_cache["token"]

    assertion = _build_assertion()
    data = {
        "grant_type": "client_credentials",
        "client_id": settings.zfabric_client_id,
        "client_assertion": assertion,
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        "audience": settings.zfabric_audience_token,
        "scope": settings.zfabric_scopes,
        "expires_in": "1800",
    }
    async with httpx.AsyncClient(verify=settings.zfabric_verify_tls) as c:
        r = await c.post(settings.zfabric_token_url, data=data,
                         headers={"Content-Type": "application/x-www-form-urlencoded"},
                         timeout=30)
        r.raise_for_status()
        token = r.json().get("access_token")
        if not token:
            raise RuntimeError(f"No access_token in response: {r.json()}")
    _token_cache["token"] = token
    _token_cache["expires_at"] = now + 1700
    logger.info("[ZFabric] Got fresh access token")
    return token


async def execute_query(
    query_name: str,
    params: dict[str, Any],
    *,
    origin: str | None = None,
) -> list[dict]:
    """Execute a ZFabric named query and return rows.

    Args:
        query_name: e.g. 'SPM_YARA_HITS', 'IOT_HUNT'
        params: dict of query params (stime, etime, malsig_id, limit, etc.)
        origin: override origin (default from settings)
    """
    origin = origin or settings.zfabric_origin
    token = await _get_access_token()

    gql_query = (
        "query querySql($req: Json!) { "
        " queryExecPassthrough(value: $req) { rows }"
        "}"
    )
    req = {
        "query": query_name,
        "origin": origin,
        "queryId": str(uuid.uuid4()),
        "params": {k: str(v) for k, v in params.items()},
    }
    payload = {"query": gql_query, "variables": {"req": req}}

    headers = {
        "Content-Type": "application/json",
        "Accept": "*/*",
        "authorization": f"Bearer {token}",
        "graphqlname": settings.zfabric_graphql_name,
    }
    if settings.zfabric_authority:
        headers["authority"] = settings.zfabric_authority

    logger.info("[ZFabric] Executing %s (origin=%s, params=%s)",
                query_name, origin, list(params.keys()))

    async with httpx.AsyncClient(verify=settings.zfabric_verify_tls) as c:
        r = await c.post(settings.zfabric_graphql_url, json=payload,
                         headers=headers, timeout=settings.zfabric_timeout)
        r.raise_for_status()
        result = r.json()

    if "errors" in result:
        raise RuntimeError(f"GraphQL errors: {json.dumps(result['errors'], indent=2)}")

    rows = result.get("data", {}).get("queryExecPassthrough", {}).get("rows", [])

    # Flatten rows if they're JSON strings
    if isinstance(rows, str):
        try:
            rows = json.loads(rows)
        except json.JSONDecodeError:
            rows = [{"raw": rows}]
    if not isinstance(rows, list):
        rows = [rows] if rows else []

    # Flatten nested dicts in each row
    flat = []
    for row in rows:
        if isinstance(row, str):
            try:
                row = json.loads(row)
            except json.JSONDecodeError:
                row = {"raw": row}
        if isinstance(row, dict):
            f = {}
            for k, v in row.items():
                if isinstance(v, dict):
                    for sk, sv in v.items():
                        f[f"{k}.{sk}"] = sv
                else:
                    f[k] = v
            flat.append(f)
        else:
            flat.append({"raw": str(row)})

    logger.info("[ZFabric] %s returned %d rows", query_name, len(flat))
    return flat
