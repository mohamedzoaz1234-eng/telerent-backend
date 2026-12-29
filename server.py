import hashlib
import hmac
import json
import os
import re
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
BOT_TOKEN = (os.getenv("BOT_TOKEN") or os.getenv("TELEGRAM_BOT_TOKEN") or "").strip()
MARKETAPP_TOKEN = os.getenv("MARKETAPP_TOKEN", "").strip()
MARKETAPP_API = os.getenv("MARKETAPP_API", "https://api.marketapp.org").rstrip("/")
ALLOWED_ORIGIN = os.getenv("ALLOWED_ORIGIN", "*").strip()
FIREBASE_CREDENTIALS_JSON = os.getenv("FIREBASE_CREDENTIALS_JSON", "").strip()
ADMIN_SECRET = os.getenv("ADMIN_SECRET", "").strip()
OWNER_USERNAME = os.getenv("OWNER_USERNAME", "Ihi_Y").lstrip("@").lower()
STARS_TO_USD_RATE = float(os.getenv("STARS_TO_USD_RATE", "0.018"))
BOT_FEE_USD = float(os.getenv("BOT_FEE_USD", "0.01"))
NETWORK_FEE_USD = float(os.getenv("NETWORK_FEE_USD", "0.08"))
SKIP_TG_VERIFY = os.getenv("SKIP_TG_VERIFY", "false").lower() == "true"

# Owner TON Wallet (for auto-signing Marketapp /pay/ transactions)
# NEVER commit or share TON_WALLET_MNEMONIC — set it ONLY in Render Environment Variables
TON_WALLET_MNEMONIC = os.getenv("TON_WALLET_MNEMONIC", "").strip()
TON_WALLET_VERSION = os.getenv("TON_WALLET_VERSION", "v5r1").strip().lower()
TONCENTER_API_KEY = os.getenv("TONCENTER_API_KEY", "").strip()

# ---------------------------------------------------------------------------
# Firebase Firestore Initialization
# ---------------------------------------------------------------------------
db = None
if FIREBASE_CREDENTIALS_JSON:
    cred_dict = json.loads(FIREBASE_CREDENTIALS_JSON)
    if not firebase_admin._apps:
        firebase_admin.initialize_app(credentials.Certificate(cred_dict))
    db = firestore.client()

app = FastAPI(title="TeleRent Backend API", version="4.1.0")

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
    # Marketapp API expects the raw token WITHOUT "Bearer " prefix
    return {"Authorization": MARKETAPP_TOKEN, "Content-Type": "application/json"}


def safe_customer_id(user_id: str) -> str:
    """Marketapp customer_id allows up to 64 chars of A-Z a-z 0-9 _ . : @ -"""
    cleaned = re.sub(r"[^A-Za-z0-9_.:@-]", "_", str(user_id))
    return cleaned[:64] or "user"


def verify_telegram_init_data(init_data: str) -> dict:
    """Validates Telegram WebApp initData using HMAC-SHA256."""
    if SKIP_TG_VERIFY:
        return {"id": "dev_user", "username": "dev_user", "first_name": "Dev"}

    if not init_data:
        raise HTTPException(status_code=401, detail="Missing Telegram initData")
    if not BOT_TOKEN:
        raise HTTPException(status_code=500, detail="BOT_TOKEN not configured")

    pairs = dict(parse_qsl(init_data, keep_blank_values=True))
    received_hash = pairs.pop("hash", None)
    if not received_hash:
        raise HTTPException(status_code=401, detail="Missing hash in initData")

    data_check_string = "\n".join(f"{k}={v}" for k, v in sorted(pairs.items()))
    secret_key = hmac.new(b"WebAppData", BOT_TOKEN.encode("utf-8"), hashlib.sha256).digest()
    computed_hash = hmac.new(
        secret_key, data_check_string.encode("utf-8"), hashlib.sha256
    ).hexdigest()

    if not hmac.compare_digest(computed_hash, received_hash):
        raise HTTPException(status_code=401, detail="Invalid Telegram initData signature")

    user_raw = pairs.get("user", "{}")
    user = json.loads(user_raw)
    if "id" not in user:
        raise HTTPException(status_code=401, detail="No Telegram user found in initData")
    return {
        "id": str(user["id"]),
        "username": user.get("username") or user.get("first_name") or f"user_{user['id']}",
        "first_name": user.get("first_name") or "",
    }


def get_or_create_user(user_id: str, username: str) -> dict:
    client = require_db()
    ref = client.collection("users").document(user_id)
    snap = ref.get()
    now = int(time.time())
    if snap.exists:
        data = snap.to_dict() or {}
        if username and data.get("username") != username:
            ref.update({"username": username, "updated_at": now})
            data["username"] = username
        return data
    new_user = {
        "user_id": user_id,
        "username": username,
        "balance_usd": 0.0,
        "created_at": now,
        "updated_at": now,
    }
    ref.set(new_user)
    return new_user


# ---------------------------------------------------------------------------
# Request Models
# ---------------------------------------------------------------------------
class StarsInvoiceRequest(BaseModel):
    stars: int = Field(..., ge=1, le=100000)
    initData: str = Field(default="")


class RentItemPayload(BaseModel):
    id: str
    name: str
    type: str = "gifts"
    number: str = ""
    daily: float = Field(..., gt=0)
    nft_address: Optional[str] = None
    price_per_day_nanograms: Optional[str] = None
    sale_during_rent: bool = False


class RentRequest(BaseModel):
    item: RentItemPayload
    days: int = Field(..., ge=1, le=365)
    initData: str = Field(default="")


class TgConnectRequest(BaseModel):
    initData: str = Field(default="")


class TgDisplayRequest(BaseModel):
    nft_address: str
    initData: str = Field(default="")


class AdminTopupRequest(BaseModel):
    user_id: str
    amount_usd: float = Field(..., gt=0)
    secret: str


# ---------------------------------------------------------------------------
# Health & User Endpoints
# ---------------------------------------------------------------------------
@app.get("/health")
def health():
    return {
        "ok": True,
        "version": "4.1.0",
        "ton_wallet_configured": bool(TON_WALLET_MNEMONIC),
        "firebase_ready": db is not None,
        "marketapp_configured": bool(MARKETAPP_TOKEN),
        "bot_token_configured": bool(BOT_TOKEN),
        "owner": f"@{OWNER_USERNAME}",
    }


@app.get("/api/balance")
def get_balance(initData: str = Query(default="")):
    tg_user = verify_telegram_init_data(initData)
    u = get_or_create_user(tg_user["id"], tg_user["username"])
    is_owner = (u.get("username") or "").lstrip("@").lower() == OWNER_USERNAME
    return {
        "ok": True,
        "user_id": tg_user["id"],
        "username": u.get("username", tg_user["username"]),
        "is_owner": is_owner,
        "balance_usd": round(float(u.get("balance_usd", 0.0)), 4),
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
            desc = data.get("description", "Failed to create invoice")
            raise HTTPException(status_code=400, detail=f"Telegram error: {desc}")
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

    if "pre_checkout_query" in update:
        pcq = update["pre_checkout_query"]
        async with httpx.AsyncClient(timeout=10.0) as http:
            await http.post(
                f"https://api.telegram.org/bot{BOT_TOKEN}/answerPreCheckoutQuery",
                json={"pre_checkout_query_id": pcq["id"], "ok": True},
            )
        return {"ok": True}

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
    if not ADMIN_SECRET or req.secret != ADMIN_SECRET:
        raise HTTPException(status_code=403, detail="Forbidden")
    client = require_db()
    get_or_create_user(req.user_id, "")
    ref = client.collection("users").document(req.user_id)
    now = int(time.time())
    ref.update({"balance_usd": firestore.Increment(req.amount_usd), "updated_at": now})
    new_bal = float((ref.get().to_dict() or {}).get("balance_usd", 0.0))
    return {"ok": True, "user_id": req.user_id, "balance_usd": round(new_bal, 4)}


# ---------------------------------------------------------------------------
# Marketapp Official /v1/rent/ Live Catalog Proxy
# ---------------------------------------------------------------------------
@app.get("/api/market/rent-items")
async def get_market_rent_items(category: str = Query(default="gifts")):
    if category not in ("gifts", "usernames", "numbers"):
        raise HTTPException(status_code=400, detail="Invalid category")
    if not MARKETAPP_TOKEN:
        raise HTTPException(status_code=500, detail="MARKETAPP_TOKEN not configured")
    async with httpx.AsyncClient(timeout=20.0) as http:
        r = await http.get(
            f"{MARKETAPP_API}/v1/rent/{category}/",
            headers=marketapp_headers(),
        )
        if r.status_code >= 400:
            raise HTTPException(status_code=r.status_code, detail=r.text)
        return r.json()


# ---------------------------------------------------------------------------
# Marketapp Official Telegram / Fragment Session Endpoints
#   1) POST /v1/rent/tg/connect/           {"customer_id": "..."}
#   2) GET  /v1/rent/tg/status/            (poll every 1.5-3s)
#   3) POST /v1/rent/tg/{nft}/display/     {"customer_id": "..."}
# ---------------------------------------------------------------------------
@app.post("/api/tg/connect")
async def tg_connect(req: TgConnectRequest):
    tg_user = verify_telegram_init_data(req.initData)
    if not MARKETAPP_TOKEN:
        raise HTTPException(status_code=500, detail="MARKETAPP_TOKEN not configured")
    cid = safe_customer_id(tg_user["id"])
    async with httpx.AsyncClient(timeout=20.0) as http:
        r = await http.post(
            f"{MARKETAPP_API}/v1/rent/tg/connect/",
            headers=marketapp_headers(),
            json={"customer_id": cid},
        )
        if r.status_code >= 400:
            raise HTTPException(status_code=r.status_code, detail=r.text)
        data = r.json()
        return {
            "ok": True,
            "customer_id": cid,
            "status": data.get("status"),
            "link": data.get("link"),
            "telegram": data.get("telegram"),
        }


@app.get("/api/tg/status")
async def tg_status(initData: str = Query(default="")):
    tg_user = verify_telegram_init_data(initData)
    if not MARKETAPP_TOKEN:
        return {"ok": True, "status": "disconnected", "detail": "MARKETAPP_TOKEN not configured"}
    cid = safe_customer_id(tg_user["id"])
    async with httpx.AsyncClient(timeout=15.0) as http:
        r = await http.get(
            f"{MARKETAPP_API}/v1/rent/tg/status/",
            headers=marketapp_headers(),
            params={"customer_id": cid},
        )
        if r.status_code >= 400:
            return {"ok": False, "status": "error", "detail": r.text}
        return {"ok": True, **r.json()}


@app.post("/api/tg/display")
async def tg_display_gift(req: TgDisplayRequest):
    tg_user = verify_telegram_init_data(req.initData)
    if not MARKETAPP_TOKEN:
        raise HTTPException(status_code=500, detail="MARKETAPP_TOKEN not configured")
    cid = safe_customer_id(tg_user["id"])
    async with httpx.AsyncClient(timeout=25.0) as http:
        r = await http.post(
            f"{MARKETAPP_API}/v1/rent/tg/{req.nft_address}/display/",
            headers=marketapp_headers(),
            json={"customer_id": cid},
        )
        if r.status_code >= 400:
            raise HTTPException(status_code=r.status_code, detail=r.text)
        return {"ok": True, "data": r.json()}


# ---------------------------------------------------------------------------
# Rent Endpoint (Atomic Firestore Deduction + Official Marketapp /pay/)
#   Note: Marketapp POST /v1/rent/{nft_address}/pay/ returns an unsigned
#   TON transaction (`transaction.messages`) that must be signed & broadcast
#   by the owner wallet associated with MARKETAPP_TOKEN.
# ---------------------------------------------------------------------------

async def sign_and_send_ton_tx(tx_payload: dict) -> Optional[str]:
    """Signs & broadcasts an unsigned Marketapp TON transaction using owner's wallet."""
    if not TON_WALLET_MNEMONIC:
        return None
    messages = (tx_payload or {}).get("messages") or []
    if not messages:
        raise RuntimeError("Marketapp returned an empty transaction payload")

    import base64
    from tonutils.client import ToncenterClient
    from tonutils.wallet import WalletV3R1, WalletV3R2, WalletV4R2, WalletV5R1
    from tonutils.wallet.data import TransferData
    from pytoniq_core import Cell, StateInit

    mnemonic_words = [w for w in TON_WALLET_MNEMONIC.split() if w]
    if len(mnemonic_words) not in (12, 24):
        raise RuntimeError("TON_WALLET_MNEMONIC must contain 12 or 24 words")

    client = ToncenterClient(api_key=TONCENTER_API_KEY or None, is_testnet=False)
    wallet_map = {
        "v3r1": WalletV3R1,
        "v3r2": WalletV3R2,
        "v4r2": WalletV4R2,
        "v5r1": WalletV5R1,
    }
    wallet_cls = wallet_map.get(TON_WALLET_VERSION, WalletV5R1)
    wallet, _, _, _ = wallet_cls.from_mnemonic(client, mnemonic_words)

    data_list = []
    for m in messages:
        body_cell = None
        if m.get("payload"):
            body_cell = Cell.one_from_boc(base64.b64decode(m["payload"]))
        state_init = None
        if m.get("stateInit"):
            si_cell = Cell.one_from_boc(base64.b64decode(m["stateInit"]))
            state_init = StateInit.deserialize(si_cell.begin_parse())
        amount_ton = int(m["amount"]) / 1e9
        data_list.append(
            TransferData(
                destination=m["address"],
                amount=amount_ton,
                body=body_cell,
                state_init=state_init,
            )
        )

    tx_hash = await wallet.batch_transfer(data_list=data_list)
    return str(tx_hash)


@app.post("/api/rent")
async def rent_item(req: RentRequest):
    tg_user = verify_telegram_init_data(req.initData)
    user_id = tg_user["id"]
    username = tg_user["username"]
    cid = safe_customer_id(user_id)
    client = require_db()

    total_usd = round((req.item.daily * req.days) + BOT_FEE_USD + NETWORK_FEE_USD, 4)
    duration_seconds = req.days * 86400
    now = int(time.time())
    expires_at = now + duration_seconds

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
    tx_payload = None
    oauth_url: Optional[str] = None
    status = "pending_tx_signature"

    if MARKETAPP_TOKEN and req.item.nft_address and req.item.price_per_day_nanograms:
        try:
            async with httpx.AsyncClient(timeout=25.0) as http:
                pay_resp = await http.post(
                    f"{MARKETAPP_API}/v1/rent/{req.item.nft_address}/pay/",
                    headers=marketapp_headers(),
                    json={
                        "duration": duration_seconds,
                        "price_per_day": str(req.item.price_per_day_nanograms),
                        "sale_during_rent": bool(req.item.sale_during_rent),
                    },
                )
                if pay_resp.status_code >= 400:
                    raise RuntimeError(f"Marketapp error {pay_resp.status_code}: {pay_resp.text}")
                pay_data = pay_resp.json()
                tx_payload = pay_data.get("transaction")

                # Auto-sign & broadcast TON transaction if TON_WALLET_MNEMONIC is configured
                if tx_payload and TON_WALLET_MNEMONIC:
                    tx_hash = await sign_and_send_ton_tx(tx_payload)
                    order_ref = tx_hash or order_ref
                    status = "paid_onchain"

                # Prepare Telegram OAuth link for this customer so the gift can be displayed
                conn_resp = await http.post(
                    f"{MARKETAPP_API}/v1/rent/tg/connect/",
                    headers=marketapp_headers(),
                    json={"customer_id": cid},
                )
                if conn_resp.status_code == 200:
                    conn_data = conn_resp.json()
                    oauth_url = conn_data.get("link")
        except Exception as exc:
            # Automatic refund to user's Firestore balance if Marketapp request fails
            user_ref.update(
                {
                    "balance_usd": firestore.Increment(total_usd),
                    "updated_at": int(time.time()),
                }
            )
            raise HTTPException(
                status_code=502,
                detail=f"فشلت عملية الاستئجار وتم إرجاع رصيدك تلقائياً: {exc}",
            )

    rental_doc = {
        "user_id": user_id,
        "customer_id": cid,
        "username": username,
        "item_id": req.item.id,
        "item_name": req.item.name,
        "item_type": req.item.type,
        "nft_address": req.item.nft_address or "",
        "number": req.item.number,
        "days": req.days,
        "duration_seconds": duration_seconds,
        "total_usd": total_usd,
        "order_ref": order_ref,
        "oauth_url": oauth_url or "",
        "status": status,
        "created_at": now,
        "expires_at": expires_at,
    }
    client.collection("rentals").document(order_ref).set(rental_doc)

    return {
        "ok": True,
        "order_ref": order_ref,
        "status": status,
        "total_usd": total_usd,
        "balance_usd": new_balance,
        "transaction": tx_payload,
        "oauth_url": oauth_url,
        "expires_at": expires_at,
    }
