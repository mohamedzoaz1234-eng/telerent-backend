import hashlib
import hmac
import json
import os
import time
from typing import Optional
from urllib.parse import parse_qsl

import firebase_admin
import httpx
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from firebase_admin import credentials, firestore
from pydantic import BaseModel, Field

# ---------------------------------------------------------------------------
# Configuration (Environment Variables on Render)
# ---------------------------------------------------------------------------
BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
MARKETAPP_TOKEN = os.getenv("MARKETAPP_TOKEN", "").strip()
MARKETAPP_API = os.getenv("MARKETAPP_API", "https://api.marketapp.org").rstrip("/")
ALLOWED_ORIGIN = os.getenv("ALLOWED_ORIGIN", "*").strip()
FIREBASE_CREDENTIALS_JSON = os.getenv("FIREBASE_CREDENTIALS_JSON", "").strip()
ADMIN_SECRET = os.getenv("ADMIN_SECRET", "").strip()
OWNER_USERNAME = os.getenv("OWNER_USERNAME", "Ihi_Y").lstrip("@").lower()
STARS_TO_USD_RATE = float(os.getenv("STARS_TO_USD_RATE", "0.018"))  # ~$0.018 per Star (~55 Stars ≈ $1)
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

app = FastAPI(title="TeleRent Backend API", version="3.0.0")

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


def marketapp_headers() -> dict:
    # Per api.marketapp.org docs: Authorization header MUST NOT include "Bearer "
    return {"Authorization": MARKETAPP_TOKEN, "Content-Type": "application/json"}


# ---------------------------------------------------------------------------
# Telegram WebApp Auth Verification
# ---------------------------------------------------------------------------
def verify_telegram_init_data(init_data: str) -> dict:
    if SKIP_TG_VERIFY:
        return {"id": "demo_user", "username": "Ihi_Y"}

    if not BOT_TOKEN:
        raise HTTPException(status_code=500, detail="BOT_TOKEN not configured")

    if not init_data:
        raise HTTPException(status_code=401, detail="افتح الموقع من داخل بوت تليجرام أولاً")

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
            "is_owner": username.lstrip("@").lower() == OWNER_USERNAME,
            "updated_at": now,
        }
        ref.set(data)
        return data
    data = snap.to_dict() or {}
    if username and data.get("username") != username:
        is_owner = username.lstrip("@").lower() == OWNER_USERNAME
        ref.update({"username": username, "is_owner": is_owner, "updated_at": now})
        data["username"] = username
        data["is_owner"] = is_owner
    return data


# ---------------------------------------------------------------------------
# Request Models
# ---------------------------------------------------------------------------
class StarsInvoiceRequest(BaseModel):
    stars: int = Field(ge=1, le=100000)
    initData: str = ""


class RentItemPayload(BaseModel):
    id: str
    name: str
    type: str = "gifts"
    number: int = 0
    daily: float = Field(gt=0)


class RentRequest(BaseModel):
    item: RentItemPayload
    days: int = Field(ge=1, le=180)
    initData: str = ""


class AdminTopupRequest(BaseModel):
    admin_secret: str
    user_id: str
    amount_usd: float = Field(gt=0)


# ---------------------------------------------------------------------------
# Health & User Endpoints
# ---------------------------------------------------------------------------
@app.get("/health")
def health():
    return {
        "ok": True,
        "owner": f"@{OWNER_USERNAME}",
        "firebase_connected": db is not None,
        "bot_configured": bool(BOT_TOKEN),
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
        "is_owner": bool(data.get("is_owner", False)),
        "balance_usd": round(float(data.get("balance_usd", 0.0)), 4),
    }


@app.get("/api/rentals")
def list_rentals(initData: str = Query(default="")):
    tg_user = verify_telegram_init_data(initData)
    client = require_db()
    docs = client.collection("rentals").where("user_id", "==", tg_user["id"]).stream()
    items = [d.to_dict() for d in docs]
    items.sort(key=lambda x: x.get("created_at", 0), reverse=True)
    return {"ok": True, "rentals": items}


# ---------------------------------------------------------------------------
# Telegram Stars (XTR) Top-Up Endpoints
# ---------------------------------------------------------------------------
@app.post("/api/stars/invoice")
async def create_stars_invoice(req: StarsInvoiceRequest):
    tg_user = verify_telegram_init_data(req.initData)
    if not BOT_TOKEN:
        raise HTTPException(status_code=500, detail="BOT_TOKEN not configured")

    credit_usd = round(req.stars * STARS_TO_USD_RATE, 2)
    payload = f"topup:{tg_user['id']}:{req.stars}:{int(time.time())}"

    tg_api = f"https://api.telegram.org/bot{BOT_TOKEN}/createInvoiceLink"
    body = {
        "title": f"شحن رصيد ({req.stars} نجمة)",
        "description": f"إضافة {credit_usd}$ إلى رصيدك في متجر استئجار الهدايا",
        "payload": payload,
        "provider_token": "",  # Must be empty string for Telegram Stars (XTR)
        "currency": "XTR",
        "prices": [{"label": f"{req.stars} Stars", "amount": req.stars}],
    }
    async with httpx.AsyncClient(timeout=15.0) as http:
        r = await http.post(tg_api, json=body)
        data = r.json()
        if not data.get("ok"):
            raise HTTPException(status_code=400, detail=data.get("description", "Failed to create invoice"))
        return {
            "ok": True,
            "invoice_url": data["result"],
            "stars": req.stars,
            "credit_usd": credit_usd,
        }


@app.post("/api/telegram/webhook")
async def telegram_webhook(request: Request):
    """Receives Telegram pre_checkout_query & successful_payment updates for Stars (XTR)."""
    update = await request.json()
    if not BOT_TOKEN:
        return {"ok": True}

    # 1) Approve pre-checkout query immediately so user payment completes
    if "pre_checkout_query" in update:
        pcq = update["pre_checkout_query"]
        async with httpx.AsyncClient(timeout=10.0) as http:
            await http.post(
                f"https://api.telegram.org/bot{BOT_TOKEN}/answerPreCheckoutQuery",
                json={"pre_checkout_query_id": pcq["id"], "ok": True},
            )
        return {"ok": True}

    # 2) Credit user's Firestore balance ONLY after verified successful_payment
    msg = update.get("message") or {}
    payment = msg.get("successful_payment")
    if payment and payment.get("currency") == "XTR":
        stars_paid = int(payment.get("total_amount", 0))
        payload = payment.get("invoice_payload", "")
        charge_id = payment.get("telegram_payment_charge_id", "")
        parts = payload.split(":")
        if len(parts) >= 3 and parts[0] == "topup":
            user_id = parts[1]
            credit_usd = round(stars_paid * STARS_TO_USD_RATE, 4)
            client = require_db()
            # Prevent double-crediting the same charge_id
            pay_ref = client.collection("payments").document(charge_id)
            if not pay_ref.get().exists:
                now = int(time.time())
                get_or_create_user(user_id, (msg.get("from") or {}).get("username", ""))
                client.collection("users").document(user_id).update(
                    {
                        "balance_usd": firestore.Increment(credit_usd),
                        "updated_at": now,
                    }
                )
                pay_ref.set(
                    {
                        "charge_id": charge_id,
                        "user_id": user_id,
                        "stars": stars_paid,
                        "credit_usd": credit_usd,
                        "created_at": now,
                    }
                )
    return {"ok": True}


# ---------------------------------------------------------------------------
# Admin Top-Up (Protected by ADMIN_SECRET)
# ---------------------------------------------------------------------------
@app.post("/api/admin/topup")
def admin_topup(req: AdminTopupRequest):
    if not ADMIN_SECRET or not hmac.compare_digest(req.admin_secret, ADMIN_SECRET):
        raise HTTPException(status_code=403, detail="Unauthorized")
    client = require_db()
    get_or_create_user(req.user_id, "")
    ref = client.collection("users").document(req.user_id)
    now = int(time.time())
    ref.update({"balance_usd": firestore.Increment(req.amount_usd), "updated_at": now})
    new_bal = float((ref.get().to_dict() or {}).get("balance_usd", 0.0))
    return {"ok": True, "user_id": req.user_id, "balance_usd": round(new_bal, 4)}


# ---------------------------------------------------------------------------
# Rent Endpoint (Atomic Deduction + Marketapp API + Fragment OAuth Link)
# ---------------------------------------------------------------------------
@app.post("/api/rent")
async def rent_item(req: RentRequest):
    tg_user = verify_telegram_init_data(req.initData)
    user_id = tg_user["id"]
    username = tg_user["username"]
    client = require_db()

    total_usd = round((req.item.daily * req.days) + BOT_FEE_USD + NETWORK_FEE_USD, 4)
    now = int(time.time())
    expires_at = now + (req.days * 86400)

    user_ref = client.collection("users").document(user_id)

    @firestore.transactional
    def deduct_balance(transaction):
        snap = user_ref.get(transaction=transaction)
        if not snap.exists:
            raise HTTPException(status_code=400, detail="رصيدك غير كافٍ — اشحن بنجوم تليجرام أولاً")
        current_bal = float((snap.to_dict() or {}).get("balance_usd", 0.0))
        if current_bal < total_usd:
            raise HTTPException(status_code=400, detail="رصيدك غير كافٍ — اشحن بنجوم تليجرام أولاً")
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
        try:
            async with httpx.AsyncClient(timeout=25.0) as http:
                rent_resp = await http.post(
                    f"{MARKETAPP_API}/v1/rent/gifts/rent/",
                    headers=marketapp_headers(),
                    json={
                        "gift_id": req.item.id,
                        "number": req.item.number,
                        "days": req.days,
                    },
                )
                if rent_resp.status_code >= 400:
                    raise RuntimeError(f"Marketapp error {rent_resp.status_code}: {rent_resp.text}")
                rent_data = rent_resp.json()
                order_ref = str(rent_data.get("order_id", order_ref))
                oauth_url = rent_data.get("oauth_url") or rent_data.get("connect_url")

                if not oauth_url:
                    tg_resp = await http.get(
                        f"{MARKETAPP_API}/v1/rent/tg/status/",
                        headers=marketapp_headers(),
                    )
                    if tg_resp.status_code == 200:
                        tg_data = tg_resp.json()
                        oauth_url = tg_data.get("oauth_url") or tg_data.get("url")
        except Exception as exc:
            # Automatic refund to user's Firestore balance if Marketapp request fails
            user_ref.update(
                {
                    "balance_usd": firestore.Increment(total_usd),
                    "updated_at": int(time.time()),
                }
            )
            raise HTTPException(status_code=502, detail=f"فشلت عملية الاستئجار وتم إرجاع رصيدك تلقائياً: {exc}")

    rental_doc = {
        "user_id": user_id,
        "username": username,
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
            headers=marketapp_headers(),
        )
        if r.status_code != 200:
            return {"ok": False, "connected": False, "detail": r.text}
        return {"ok": True, "data": r.json()}
