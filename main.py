import os, time
import requests
import psycopg2
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import RedirectResponse
from dotenv import load_dotenv

load_dotenv()

app = FastAPI(title="Groww Proxy API", version="1.0.0")

# ====== REQUIRED ENV ======
PROXY_API_KEY = os.getenv("PROXY_API_KEY", "")
DATABASE_URL = os.getenv("DATABASE_URL", "")
APP_BASE_URL = os.getenv("APP_BASE_URL", "")

GROWW_AUTH_URL = os.getenv("GROWW_AUTH_URL", "")
GROWW_TOKEN_URL = os.getenv("GROWW_TOKEN_URL", "")
GROWW_API_BASE_URL = os.getenv("GROWW_API_BASE_URL", "")

GROWW_CLIENT_ID = os.getenv("GROWW_CLIENT_ID", "")
GROWW_CLIENT_SECRET = os.getenv("GROWW_CLIENT_SECRET", "")

if not PROXY_API_KEY:
    print("WARNING: PROXY_API_KEY missing")
if not DATABASE_URL:
    print("WARNING: DATABASE_URL missing")

# ====== DB HELPERS ======
def db():
    return psycopg2.connect(DATABASE_URL)

def init_db():
    conn = db()
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS groww_tokens (
            id INTEGER PRIMARY KEY,
            access_token TEXT,
            refresh_token TEXT,
            expires_at BIGINT
        );
    """)
    cur.execute("INSERT INTO groww_tokens (id) VALUES (1) ON CONFLICT (id) DO NOTHING;")
    conn.commit()
    cur.close()
    conn.close()

def get_tokens():
    conn = db()
    cur = conn.cursor()
    cur.execute("SELECT access_token, refresh_token, expires_at FROM groww_tokens WHERE id=1;")
    row = cur.fetchone()
    cur.close()
    conn.close()
    if not row:
        return None
    return {"access_token": row[0], "refresh_token": row[1], "expires_at": row[2] or 0}

def save_tokens(access_token, refresh_token, expires_at):
    conn = db()
    cur = conn.cursor()
    cur.execute("""
        UPDATE groww_tokens
        SET access_token=%s, refresh_token=%s, expires_at=%s
        WHERE id=1;
    """, (access_token, refresh_token, expires_at))
    conn.commit()
    cur.close()
    conn.close()

# ====== SECURITY ======
def require_proxy_auth(authorization: str | None):
    if not authorization or authorization.strip() != f"Bearer {PROXY_API_KEY}":
        raise HTTPException(status_code=401, detail="Unauthorized")

def token_valid(t):
    return t and t.get("access_token") and int(time.time()) < int(t.get("expires_at", 0)) - 30

def refresh_if_needed():
    t = get_tokens()
    if token_valid(t):
        return t["access_token"]

    if not t or not t.get("refresh_token"):
        raise HTTPException(status_code=401, detail="Groww not connected. Visit /auth/start first.")

    # NOTE: Adjust these fields if Groww requires different parameter names.
    payload = {
        "grant_type": "refresh_token",
        "refresh_token": t["refresh_token"],
        "client_id": GROWW_CLIENT_ID,
        "client_secret": GROWW_CLIENT_SECRET,
    }
    r = requests.post(GROWW_TOKEN_URL, data=payload, timeout=30)
    if r.status_code != 200:
        raise HTTPException(status_code=401, detail=f"Token refresh failed: {r.text}")

    j = r.json()
    access_token = j["access_token"]
    refresh_token = j.get("refresh_token", t["refresh_token"])
    expires_in = int(j.get("expires_in", 3600))
    expires_at = int(time.time()) + expires_in

    save_tokens(access_token, refresh_token, expires_at)
    return access_token

@app.on_event("startup")
def on_startup():
    init_db()

# ====== BASIC ======
@app.get("/health")
def health():
    return {"ok": True}

@app.get("/auth/status")
def auth_status():
    t = get_tokens()
    return {
        "connected": bool(t and t.get("access_token")),
        "expires_at": (t or {}).get("expires_at", 0)
    }

# ====== OAUTH (YOU DO THIS ONCE IN BROWSER) ======
@app.get("/auth/start")
def auth_start():
    # Standard OAuth2 authorization code flow
    # NOTE: You MUST set the callback URL in Groww to: {APP_BASE_URL}/auth/callback
    redirect_uri = f"{APP_BASE_URL}/auth/callback"

    # These query params can differ per provider; adjust if Groww needs different names.
    params = {
        "response_type": "code",
        "client_id": GROWW_CLIENT_ID,
        "redirect_uri": redirect_uri,
        "scope": "orders holdings positions margin data",
        "state": "single_user_state"
    }
    url = requests.Request("GET", GROWW_AUTH_URL, params=params).prepare().url
    return RedirectResponse(url)

@app.get("/auth/callback")
def auth_callback(code: str | None = None, state: str | None = None):
    if not code:
        raise HTTPException(status_code=400, detail="Missing code")

    redirect_uri = f"{APP_BASE_URL}/auth/callback"

    # Exchange code for tokens
    payload = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "client_id": GROWW_CLIENT_ID,
        "client_secret": GROWW_CLIENT_SECRET,
    }
    r = requests.post(GROWW_TOKEN_URL, data=payload, timeout=30)
    if r.status_code != 200:
        raise HTTPException(status_code=400, detail=f"Token exchange failed: {r.text}")

    j = r.json()
    access_token = j["access_token"]
    refresh_token = j.get("refresh_token")
    expires_in = int(j.get("expires_in", 3600))
    expires_at = int(time.time()) + expires_in

    save_tokens(access_token, refresh_token, expires_at)
    return {"ok": True, "message": "Groww connected. You can close this tab."}

# ====== PROXY ENDPOINTS (CHATGPT CALLS THESE) ======
@app.get("/v1/holdings")
def holdings(authorization: str | None = Header(default=None)):
    require_proxy_auth(authorization)
    at = refresh_if_needed()
    r = requests.get(
        f"{GROWW_API_BASE_URL}/holdings",
        headers={"Authorization": f"Bearer {at}"},
        timeout=30,
    )
    return r.json()

@app.get("/v1/positions")
def positions(authorization: str | None = Header(default=None)):
    require_proxy_auth(authorization)
    at = refresh_if_needed()
    r = requests.get(
        f"{GROWW_API_BASE_URL}/positions",
        headers={"Authorization": f"Bearer {at}"},
        timeout=30,
    )
    return r.json()
