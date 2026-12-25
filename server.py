import hashlib
import hmac
import json
import os
import time
from typing import Optional
from urllib.parse import parse_qsl

import firebase_admin
import httpx
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from firebase_admin import credentials, firestore
from pydantic import BaseModel, Field

# ---------------------------------------------------------------------------
# Configuration (set these as Environment Variables on Railway / Render)
# ---------------------------------------------------------------------------
BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
MARKETAPP_TOKEN = os.getenv("MARKETAPP_TOKEN", "").strip()
MARKETAPP_API = os.getenv("MARKETAPP_API", "https://api.marketapp.org").rstrip("/")
ALLOWED_ORIGIN = os.getenv("ALLOWED_ORIGIN", "*").strip()
FIREBASE_CREDENTIALS_JSON = os.getenv("FIREBASE_CREDENTIALS_JSON", "").strip()
ADMIN_SECRET = os.getenv("ADMIN_SECRET", "").strip()
BOT_FEE_USD = float(os.getenv("BOT_FEE_USD", "0.01"))
NETWORK_FEE_USD = float(os.getenv("NETWORK_FEE_USD", "0.08"))
SKIP_TG_VERIFY = os.getenv("SKIP_TG_VERIFY", "false").lower() == "true"

# ---------------------------------------------------------------------------
# Firebase Firestore Initialization
# ---------------------------------------------------------------------------
db = None
if FIREBASE_CREDENTIALS_JSON:
    cred_dict = json.loads(FIREBASE_CREDENTIALS_JSON)
    if not firebase_admin._apps:
        firebase_admin.initialize_app(credentials.Certificate(cred_dict))
    db = firestore.client()

app = FastAPI(title="TeleRent Firebase Backend", version="2.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[ALLOWED_ORIGIN] if ALLOWED_ORIGIN != "*" else ["*"],
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


def require_db():
    if db is None:
        raise HTTPException(
            status_code=500,
            detail="FIREBASE_CREDENTIALS_JSON is not configured on the server.",
        )
    return db


# ---------------------------------------------------------------------------
# Telegram WebApp Auth Verification
# ---------------------------------------------------------------------------
def verify_telegram_init_data(init_data: str) -> dict:
    if SKIP_TG_VERIFY or not BOT_TOKEN:
        return {"id": "demo_user", "username": "user_demo"}

    if not init_data:
        raise HTTPException(status_code=401, detail="Missing Telegram initData")

    parsed = dict(parse_qsl(init_data, keep_blank_values=True))
    received_hash = parsed.pop("hash", None)
    if not received_hash:
        raise HTTPException(status_code=401, detail="Missing Telegram hash")

    data_check = "\n".join(f"{k}={v}" for k, v in sorted(parsed.items()))
    secret_key = hmac.new(b"WebAppData", BOT_TOKEN.encode(), hashlib.sha256).digest()
    calc_hash = hmac.new(secret_key, data_check.encode(), hashlib.sha256).hexdigest()

    if not hmac.compare_digest(calc_hash, received_hash):
        raise HTTPException(status_code=403, detail="Invalid Telegram signature")

    try:
        user = json.loads(parsed.get("user", "{}"))
    except json.JSONDecodeError:
        user = {}

    return {
        "id": str(user.get("id", "")),
        "username": user.get("username") or user.get("first_name") or "",
    }


def get_or_create_user(user_id: str, username: str) -> dict:
    client = require_db()
    ref = client.collection("users").document(user_id)
    snap = ref.get()
    now = int(time.time())
    if not snap.exists:
        data = {
            "user_id": user_id,
            "username": username,
            "balance_usd": 0.0,
            "updated_at": now,
        }
        ref.set(data)
        return data
    data = snap.to_dict() or {}
    if username and data.get("username") != username:
        ref.update({"username": username, "updated_at": now})
        data["username"] = username
    return data


# ---------------------------------------------------------------------------
# Request Models
# ---------------------------------------------------------------------------
class RentItemPayload(BaseModel):
    id: str
    name: str
    type: str = "gifts"
    number: int = 0
    daily: float = Field(gt=0)


class RentRequest(BaseModel):
    item: RentItemPayload
    days: int = Field(ge=1, le=180)
    username: str = ""
    initData: str = ""


class AdminTopupRequest(BaseModel):
    admin_secret: str
    user_id: str
    amount_usd: float = Field(gt=0)


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------
@app.get("/health")
def health():
    return {
        "ok": True,
        "firebase_connected": db is not None,
        "marketapp_configured": bool(MARKETAPP_TOKEN),
    }


@app.get("/api/balance")
def get_balance(initData: str = Query(default="")):
    tg_user = verify_telegram_init_data(initData)
    data = get_or_create_user(tg_user["id"], tg_user["username"])
    return {
        "ok": True,
        "user_id": data["user_id"],
        "username": data.get("username", ""),
        "balance_usd": round(float(data.get("balance_usd", 0.0)), 4),
    }


@app.get("/api/rentals")
def list_rentals(initData: str = Query(default="")):
    tg_user = verify_telegram_init_data(initData)
    client = require_db()
    docs = (
        client.collection("rentals")
        .where("user_id", "==", tg_user["id"])
        .stream()
    )
    items = [d.to_dict() for d in docs]
    items.sort(key=lambda x: x.get("created_at", 0), reverse=True)
    return {"ok": True, "rentals": items}


@app.post("/api/admin/topup")
def admin_topup(req: AdminTopupRequest):
    if not ADMIN_SECRET or not hmac.compare_digest(req.admin_secret, ADMIN_SECRET):
        raise HTTPException(status_code=403, detail="Unauthorized")
    client = require_db()
    get_or_create_user(req.user_id, "")
    ref = client.collection("users").document(req.user_id)
    now = int(time.time())
    ref.update(
        {
            "balance_usd": firestore.Increment(req.amount_usd),
            "updated_at": now,
        }
    )
    new_bal = float((ref.get().to_dict() or {}).get("balance_usd", 0.0))
    return {"ok": True, "user_id": req.user_id, "balance_usd": round(new_bal, 4)}


@app.post("/api/rent")
async def rent_item(req: RentRequest):
    tg_user = verify_telegram_init_data(req.initData)
    user_id = tg_user["id"]
    username = tg_user["username"] or req.username
    client = require_db()

    total_usd = round((req.item.daily * req.days) + BOT_FEE_USD + NETWORK_FEE_USD, 4)
    now = int(time.time())
    expires_at = now + (req.days * 86400)

    # Atomic Firestore transaction: verify and deduct balance
    user_ref = client.collection("users").document(user_id)

    @firestore.transactional
    def deduct_balance(transaction):
        snap = user_ref.get(transaction=transaction)
        if not snap.exists:
            current_bal = 0.0
            transaction.set(
                user_ref,
                {
                    "user_id": user_id,
                    "username": username,
                    "balance_usd": 0.0,
                    "updated_at": now,
                },
            )
        else:
            current_bal = float((snap.to_dict() or {}).get("balance_usd", 0.0))

        if current_bal < total_usd:
            raise HTTPException(status_code=400, detail="Insufficient balance")

        new_bal = round(current_bal - total_usd, 4)
        transaction.update(
            user_ref,
            {"balance_usd": new_bal, "username": username, "updated_at": now},
        )
        return new_bal

    tx = client.transaction()
    new_balance = deduct_balance(tx)

    order_ref = f"ORD-{now}"
    oauth_url: Optional[str] = None

    if MARKETAPP_TOKEN:
        headers = {"Authorization": f"Bearer {MARKETAPP_TOKEN}"}
        try:
            async with httpx.AsyncClient(timeout=25.0) as http:
                rent_resp = await http.post(
                    f"{MARKETAPP_API}/v1/rent/gifts/rent/",
                    headers=headers,
                    json={
                        "gift_id": req.item.id,
                        "number": req.item.number,
                        "days": req.days,
                    },
                )
                if rent_resp.status_code >= 400:
                    raise RuntimeError(f"Upstream {rent_resp.status_code}: {rent_resp.text}")
                rent_data = rent_resp.json()
                order_ref = str(rent_data.get("order_id", order_ref))
                oauth_url = rent_data.get("oauth_url") or rent_data.get("connect_url")

                if not oauth_url:
                    tg_resp = await http.get(
                        f"{MARKETAPP_API}/v1/rent/tg/status/",
                        headers=headers,
                    )
                    if tg_resp.status_code == 200:
                        tg_data = tg_resp.json()
                        oauth_url = tg_data.get("oauth_url") or tg_data.get("url")
        except Exception as exc:
            # Refund automatically on failure
            user_ref.update(
                {
                    "balance_usd": firestore.Increment(total_usd),
                    "updated_at": int(time.time()),
                }
            )
            raise HTTPException(status_code=502, detail=f"Rental failed and refunded: {exc}")

    rental_doc = {
        "user_id": user_id,
        "item_id": req.item.id,
        "item_name": req.item.name,
        "item_type": req.item.type,
        "number": req.item.number,
        "days": req.days,
        "total_usd": total_usd,
        "order_ref": order_ref,
        "oauth_url": oauth_url or "",
        "created_at": now,
        "expires_at": expires_at,
    }
    client.collection("rentals").document(order_ref).set(rental_doc)

    return {
        "ok": True,
        "order_ref": order_ref,
        "total_usd": total_usd,
        "balance_usd": new_balance,
        "oauth_url": oauth_url,
        "expires_at": expires_at,
    }


@app.get("/api/fragment/status")
async def fragment_status(initData: str = Query(default="")):
    verify_telegram_init_data(initData)
    if not MARKETAPP_TOKEN:
        return {"ok": True, "connected": False, "detail": "MARKETAPP_TOKEN not configured"}
    async with httpx.AsyncClient(timeout=15.0) as http:
        r = await http.get(
            f"{MARKETAPP_API}/v1/rent/tg/status/",
            headers={"Authorization": f"Bearer {MARKETAPP_TOKEN}"},
        )
        if r.status_code != 200:
            return {"ok": False, "connected": False, "detail": r.text}
        return {"ok": True, "data": r.json()}
