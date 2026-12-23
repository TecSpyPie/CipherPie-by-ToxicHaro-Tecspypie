#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
DaRkSiDeNeT - private end-to-end encrypted chat  (relay + blind feed store)
=========================================================================

A tiny relay: it rooms people by a code and passes messages between them, but it
NEVER sees what's inside. Every message is encrypted in the browser with a key
derived from a passphrase the server never receives, so the server only ever
relays scrambled bytes. It also relays WebRTC call-setup messages.

It additionally stores a shared "news feed" per room so posts persist even when
everyone is offline. Feed items are stored OPAQUE: each one is a blob the browser
already encrypted, so the server keeps ciphertext it cannot read.

Serves the web app (works on Windows, Android and iPhone in a browser, and
installs to the phone home screen) from the same port.

by ToxicHaro & Tecspypie.
"""

import asyncio
import hashlib
import json
import os
import time
from collections import defaultdict

import aiohttp
import xml.etree.ElementTree as ET
from aiohttp import web, WSMsgType

HERE = os.path.dirname(os.path.abspath(__file__))
STATIC = os.path.join(HERE, "static")
DATA_DIR = os.environ.get("DATA_DIR", os.path.join(HERE, "data"))
os.makedirs(DATA_DIR, exist_ok=True)

ROOMS = defaultdict(set)   # room code -> set of websockets
PEERS = {}                 # ws -> {"room","name"}
MAX_PER_ROOM = 50
MAX_FEED_ITEMS = 2000


# ----------------------------- relay -----------------------------
async def index(request):
    return web.FileResponse(os.path.join(STATIC, "index.html"))


def _names(room):
    return [PEERS[w]["name"] for w in ROOMS.get(room, ()) if w in PEERS]


def _members(room):
    out = []
    for w in ROOMS.get(room, ()):
        info = PEERS.get(w)
        if info:
            out.append({"name": info["name"], "pid": info.get("pid", "")})
    return out


async def _broadcast(room, payload, exclude=None):
    for ws in list(ROOMS.get(room, ())):
        if ws is exclude:
            continue
        try:
            await ws.send_json(payload)
        except Exception:
            pass


async def _leave(ws):
    info = PEERS.pop(ws, None)
    if not info:
        return
    room, name = info["room"], info["name"]
    ROOMS[room].discard(ws)
    if not ROOMS[room]:
        ROOMS.pop(room, None)
    else:
        await _broadcast(room, {"type": "presence", "event": "left", "name": name,
                                "count": len(ROOMS.get(room, ())), "users": _names(room),
                                "members": _members(room)})


async def ws_handler(request):
    ws = web.WebSocketResponse(heartbeat=25, max_msg_size=24 * 1024 * 1024)
    await ws.prepare(request)
    try:
        async for msg in ws:
            if msg.type == WSMsgType.ERROR:
                break
            if msg.type != WSMsgType.TEXT:
                continue
            try:
                data = json.loads(msg.data)
            except Exception:
                continue

            mtype = data.get("type")

            if mtype == "join":
                room = str(data.get("room", ""))[:64].strip()
                name = str(data.get("name", "friend"))[:40]
                pid = str(data.get("pid", ""))[:40]
                did = str(data.get("did", ""))[:80]
                if not room:
                    await ws.send_json({"type": "error", "error": "no room code"})
                    continue
                reg = await _reg_load()
                meta = reg.get(room) or {}
                if did and did in meta.get("bans", []):
                    await ws.send_json({"type": "banned"})
                    try:
                        await ws.close()
                    except Exception:
                        pass
                    continue
                if len(ROOMS.get(room, ())) >= MAX_PER_ROOM:
                    await ws.send_json({"type": "error", "error": "room full"})
                    continue
                ROOMS[room].add(ws)
                PEERS[ws] = {"room": room, "name": name, "pid": pid, "did": did}
                await ws.send_json({"type": "joined", "count": len(ROOMS[room]), "users": _names(room),
                                    "members": _members(room), "wiped_at": meta.get("wiped_at", 0)})
                await _broadcast(room, {"type": "presence", "event": "joined", "name": name,
                                        "count": len(ROOMS[room]), "users": _names(room),
                                        "members": _members(room)}, exclude=ws)
                continue

            if ws not in PEERS:
                continue

            room = PEERS[ws]["room"]
            # relay everything else blind to the other peers
            data["_t"] = int(time.time() * 1000)
            await _broadcast(room, data, exclude=ws)
            if mtype in ("msg", "file"):
                connected = {PEERS[w].get("did") for w in ROOMS.get(room, ()) if w in PEERS}
                asyncio.create_task(_push_room(room, connected))
    finally:
        await _leave(ws)
    return ws


# ----------------------------- feed (blind store) -----------------------------
# Feed items persist in object storage (an S3 bucket) when configured, so they
# survive restarts and redeploys. The server stores only the opaque ciphertext
# the browser produced, so it stays blind. Falls back to local disk (used in
# development, or if the bucket env isn't set) so the app always runs.
S3_ENDPOINT = os.environ.get("S3_ENDPOINT", "")
S3_BUCKET = os.environ.get("S3_BUCKET", "")
S3_KEY = os.environ.get("S3_KEY", "")
S3_SECRET = os.environ.get("S3_SECRET", "")
S3_REGION = os.environ.get("S3_REGION", "auto")

_s3_client = None
_feed_locks = {}   # room -> asyncio.Lock (one server process, so this serialises writes)


def _s3():
    global _s3_client
    if not (S3_ENDPOINT and S3_BUCKET and S3_KEY and S3_SECRET):
        return None
    if _s3_client is None:
        import boto3
        from botocore.config import Config
        _s3_client = boto3.client(
            "s3", endpoint_url=S3_ENDPOINT,
            aws_access_key_id=S3_KEY, aws_secret_access_key=S3_SECRET,
            region_name=S3_REGION,
            config=Config(signature_version="s3v4",
                          s3={"addressing_style": "path"}),
        )
    return _s3_client


def _feed_lock(room):
    lk = _feed_locks.get(room)
    if lk is None:
        lk = asyncio.Lock()
        _feed_locks[room] = lk
    return lk


def _feed_key(room):
    h = hashlib.sha256(room.encode("utf-8")).hexdigest()[:40]
    return "feed/" + h + ".jsonl"


def _feed_path(room):
    h = hashlib.sha256(room.encode("utf-8")).hexdigest()[:40]
    return os.path.join(DATA_DIR, "feed_" + h + ".jsonl")


def _read_raw(room):
    """Return the room's feed file as text ('' if none). Blocking; run in executor."""
    cli = _s3()
    if cli is not None:
        try:
            obj = cli.get_object(Bucket=S3_BUCKET, Key=_feed_key(room))
            return obj["Body"].read().decode("utf-8")
        except Exception as e:
            if "NoSuchKey" in str(e) or "404" in str(e) or "Not Found" in str(e):
                return ""
            raise
    path = _feed_path(room)
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            return f.read()
    return ""


def _write_raw(room, text):
    """Replace the room's feed file with text. Blocking; run in executor."""
    cli = _s3()
    if cli is not None:
        cli.put_object(Bucket=S3_BUCKET, Key=_feed_key(room),
                       Body=text.encode("utf-8"),
                       ContentType="application/x-ndjson")
        return
    with open(_feed_path(room), "w", encoding="utf-8") as f:
        f.write(text)


def _parse(text):
    items = []
    for line in text.splitlines():
        line = line.strip()
        if line:
            try:
                items.append(json.loads(line))
            except Exception:
                pass
    return items


async def feed_get(request):
    room = str(request.query.get("room", ""))[:64]
    if not room:
        return web.json_response({"items": []})
    loop = asyncio.get_event_loop()
    try:
        text = await loop.run_in_executor(None, _read_raw, room)
    except Exception:
        return web.json_response({"items": []})
    items = _parse(text)
    reg = await _reg_load()
    meta = reg.get(room) or {}
    return web.json_response({"items": items[-MAX_FEED_ITEMS:], "wiped_at": meta.get("wiped_at", 0)})


async def feed_post(request):
    try:
        data = await request.json()
    except Exception:
        return web.json_response({"ok": False, "error": "bad json"}, status=400)
    room = str(data.get("room", ""))[:64].strip()
    item = data.get("item")
    # item must be an opaque encrypted blob {iv, ct}
    if not room or not isinstance(item, dict) or "iv" not in item or "ct" not in item:
        return web.json_response({"ok": False, "error": "bad item"}, status=400)
    rec = {"iv": str(item["iv"])[:64], "ct": str(item["ct"])[:2_000_000],
           "_t": int(time.time() * 1000), "_id": os.urandom(8).hex()}
    loop = asyncio.get_event_loop()
    async with _feed_lock(room):
        try:
            text = await loop.run_in_executor(None, _read_raw, room)
            items = _parse(text)
            items.append(rec)
            items = items[-MAX_FEED_ITEMS:]
            out = "".join(json.dumps(x) + "\n" for x in items)
            await loop.run_in_executor(None, _write_raw, room, out)
        except Exception:
            return web.json_response({"ok": False, "error": "store failed"}, status=500)
    return web.json_response({"ok": True, "id": rec["_id"], "t": rec["_t"]})


# -------------------- public rooms registry + admin (bucket-backed) --------------------
REG_KEY = "public_rooms.json"
_reg_lock = asyncio.Lock()
_reg_cache = {"t": 0.0, "data": {}}


def _reg_read_raw():
    cli = _s3()
    if cli is not None:
        try:
            obj = cli.get_object(Bucket=S3_BUCKET, Key=REG_KEY)
            return obj["Body"].read().decode("utf-8")
        except Exception as e:
            if "NoSuchKey" in str(e) or "404" in str(e) or "Not Found" in str(e):
                return "{}"
            raise
    path = os.path.join(DATA_DIR, "public_rooms.json")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            return f.read()
    return "{}"


def _reg_write_raw(text):
    cli = _s3()
    if cli is not None:
        cli.put_object(Bucket=S3_BUCKET, Key=REG_KEY,
                       Body=text.encode("utf-8"), ContentType="application/json")
        return
    with open(os.path.join(DATA_DIR, "public_rooms.json"), "w", encoding="utf-8") as f:
        f.write(text)


def _reg_parse(text):
    try:
        d = json.loads(text or "{}")
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


async def _reg_load(force=False):
    now = time.time()
    if not force and _reg_cache["t"] and (now - _reg_cache["t"]) < 5:
        return _reg_cache["data"]
    loop = asyncio.get_event_loop()
    try:
        text = await loop.run_in_executor(None, _reg_read_raw)
    except Exception:
        text = "{}"
    _reg_cache["data"] = _reg_parse(text)
    _reg_cache["t"] = now
    return _reg_cache["data"]


def _check_admin(meta, key):
    ah = (meta or {}).get("adminHash", "")
    if not ah:
        return False
    return hashlib.sha256(("cpadmin|" + (key or "")).encode("utf-8")).hexdigest() == ah


async def rooms_list(request):
    reg = await _reg_load()
    out = [{"name": name, "members": len(ROOMS.get(name, ())),
            "public": bool(reg[name].get("public"))} for name in reg]
    out.sort(key=lambda r: (-r["members"], r["name"].lower()))
    return web.json_response({"rooms": out})


async def rooms_register(request):
    try:
        data = await request.json()
    except Exception:
        return web.json_response({"ok": False}, status=400)
    name = str(data.get("room", ""))[:64].strip()
    admin_hash = str(data.get("adminHash", ""))[:128]
    is_public = bool(data.get("public"))
    if not name:
        return web.json_response({"ok": False, "error": "no room"}, status=400)
    loop = asyncio.get_event_loop()
    async with _reg_lock:
        reg = _reg_parse(await loop.run_in_executor(None, _reg_read_raw))
        meta = reg.get(name)
        if not meta:
            reg[name] = {"created": int(time.time() * 1000), "public": is_public,
                         "adminHash": admin_hash, "bans": [], "wiped_at": 0}
        else:
            if admin_hash and not meta.get("adminHash"):
                meta["adminHash"] = admin_hash
            if is_public and not meta.get("public"):
                meta["public"] = True
        await loop.run_in_executor(None, _reg_write_raw, json.dumps(reg))
        _reg_cache["data"] = reg
        _reg_cache["t"] = time.time()
    return web.json_response({"ok": True})


async def admin_action(request):
    try:
        data = await request.json()
    except Exception:
        return web.json_response({"ok": False}, status=400)
    room = str(data.get("room", ""))[:64].strip()
    action = str(data.get("action", ""))
    target = str(data.get("target", ""))[:60]
    key = str(data.get("adminKey", ""))
    loop = asyncio.get_event_loop()
    wiped_at = 0
    async with _reg_lock:
        reg = _reg_parse(await loop.run_in_executor(None, _reg_read_raw))
        meta = reg.get(room)
        if not meta:
            return web.json_response({"ok": False, "error": "no such room"}, status=404)
        if not _check_admin(meta, key):
            return web.json_response({"ok": False, "error": "bad admin key"}, status=403)
        if action == "verify":
            return web.json_response({"ok": True})
        mutated = False
        if action == "ban":
            did = None
            for w in ROOMS.get(room, ()):
                info = PEERS.get(w)
                if info and info.get("pid") == target:
                    did = info.get("did")
                    break
            if did and did not in meta["bans"]:
                meta["bans"].append(did)
                meta["bans"] = meta["bans"][-500:]
                mutated = True
        elif action == "wipe":
            meta["wiped_at"] = int(time.time() * 1000)
            wiped_at = meta["wiped_at"]
            mutated = True
        elif action == "delete":
            reg.pop(room, None)
            mutated = True
        if mutated:
            await loop.run_in_executor(None, _reg_write_raw, json.dumps(reg))
            _reg_cache["data"] = reg
            _reg_cache["t"] = time.time()
    if action in ("kick", "ban"):
        for w in list(ROOMS.get(room, ())):
            info = PEERS.get(w)
            if info and info.get("pid") == target:
                try:
                    await w.send_json({"type": "kicked", "reason": action})
                    await w.close()
                except Exception:
                    pass
        await _broadcast(room, {"type": "adminkick", "target": target, "action": action})
    elif action == "wipe":
        async with _feed_lock(room):
            try:
                await loop.run_in_executor(None, _write_raw, room, "")
            except Exception:
                pass
        await _broadcast(room, {"type": "wiped", "t": wiped_at})
    elif action == "delete":
        async with _feed_lock(room):
            try:
                await loop.run_in_executor(None, _write_raw, room, "")
            except Exception:
                pass
        for w in list(ROOMS.get(room, ())):
            try:
                await w.send_json({"type": "kicked", "reason": "deleted"})
                await w.close()
            except Exception:
                pass
    return web.json_response({"ok": True})


# -------------------- web push (notify when the app is closed) --------------------
VAPID_PRIVATE_B64 = os.environ.get("VAPID_PRIVATE_B64", "")
VAPID_SUBJECT = os.environ.get("VAPID_SUBJECT", "mailto:admin@darksidenet.app")
SUBS_KEY = "push_subs.json"
_subs_lock = asyncio.Lock()
_subs_cache = {"t": 0.0, "data": {}}


def _subs_read_raw():
    cli = _s3()
    if cli is not None:
        try:
            obj = cli.get_object(Bucket=S3_BUCKET, Key=SUBS_KEY)
            return obj["Body"].read().decode("utf-8")
        except Exception as e:
            if "NoSuchKey" in str(e) or "404" in str(e) or "Not Found" in str(e):
                return "{}"
            raise
    path = os.path.join(DATA_DIR, "push_subs.json")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            return f.read()
    return "{}"


def _subs_write_raw(text):
    cli = _s3()
    if cli is not None:
        cli.put_object(Bucket=S3_BUCKET, Key=SUBS_KEY,
                       Body=text.encode("utf-8"), ContentType="application/json")
        return
    with open(os.path.join(DATA_DIR, "push_subs.json"), "w", encoding="utf-8") as f:
        f.write(text)


async def _subs_load(force=False):
    now = time.time()
    if not force and _subs_cache["t"] and (now - _subs_cache["t"]) < 10:
        return _subs_cache["data"]
    loop = asyncio.get_event_loop()
    try:
        text = await loop.run_in_executor(None, _subs_read_raw)
    except Exception:
        text = "{}"
    _subs_cache["data"] = _reg_parse(text)
    _subs_cache["t"] = now
    return _subs_cache["data"]


async def push_subscribe(request):
    try:
        data = await request.json()
    except Exception:
        return web.json_response({"ok": False}, status=400)
    room = str(data.get("room", ""))[:64].strip()
    did = str(data.get("did", ""))[:80]
    sub = data.get("subscription")
    if not did or not isinstance(sub, dict) or not sub.get("endpoint"):
        return web.json_response({"ok": False, "error": "bad sub"}, status=400)
    loop = asyncio.get_event_loop()
    async with _subs_lock:
        subs = _reg_parse(await loop.run_in_executor(None, _subs_read_raw))
        ent = subs.get(did) or {"sub": sub, "rooms": []}
        ent["sub"] = sub
        rooms = ent.get("rooms") or []
        if room and room not in rooms:
            rooms.append(room)
        ent["rooms"] = rooms[-50:]
        ent["t"] = int(time.time() * 1000)
        subs[did] = ent
        await loop.run_in_executor(None, _subs_write_raw, json.dumps(subs))
        _subs_cache["data"] = subs
        _subs_cache["t"] = time.time()
    return web.json_response({"ok": True})


def _send_one_push(sub, payload):
    """Blocking. Returns 'ok' | 'gone' | 'err'."""
    if not VAPID_PRIVATE_B64:
        return "err"
    try:
        import base64 as _b64
        from pywebpush import webpush, WebPushException
        pem = _b64.b64decode(VAPID_PRIVATE_B64).decode("utf-8")
        try:
            webpush(subscription_info=sub, data=payload, vapid_private_key=pem,
                    vapid_claims={"sub": VAPID_SUBJECT}, timeout=10)
            return "ok"
        except WebPushException as e:
            code = getattr(getattr(e, "response", None), "status_code", 0)
            return "gone" if code in (404, 410) else "err"
    except Exception:
        return "err"


async def _push_room(room, exclude_dids):
    """Notify a room's subscribers who aren't currently connected."""
    if not VAPID_PRIVATE_B64:
        return
    subs = await _subs_load()
    targets = [(did, ent) for did, ent in subs.items()
               if room in (ent.get("rooms") or []) and did not in exclude_dids]
    if not targets:
        return
    payload = json.dumps({"title": "DaRkSiDeNeT", "body": "New message in " + room, "room": room})
    loop = asyncio.get_event_loop()
    gone = []
    for did, ent in targets:
        res = await loop.run_in_executor(None, _send_one_push, ent.get("sub"), payload)
        if res == "gone":
            gone.append(did)
    if gone:
        async with _subs_lock:
            subs2 = _reg_parse(await loop.run_in_executor(None, _subs_read_raw))
            for did in gone:
                subs2.pop(did, None)
            await loop.run_in_executor(None, _subs_write_raw, json.dumps(subs2))
            _subs_cache["data"] = subs2
            _subs_cache["t"] = time.time()


_icon_png = None


def _render_icon():
    from io import BytesIO
    from PIL import Image, ImageDraw
    size = 180
    img = Image.new("RGBA", (size, size), (11, 16, 32, 255))
    d = ImageDraw.Draw(img)
    m = size * 0.16
    d.ellipse([m, m, size - m, size - m], outline=(124, 92, 255, 255), width=max(3, int(size * 0.035)))
    bw, bh = size * 0.34, size * 0.26
    bx, by = (size - bw) / 2, size * 0.46
    sw = max(3, int(size * 0.05))
    aw = bw * 0.56
    ax, ay = (size - aw) / 2, by - aw * 0.55
    d.arc([ax, ay, ax + aw, ay + aw], start=180, end=360, fill=(54, 209, 220, 255), width=sw)
    d.rounded_rectangle([bx, by, bx + bw, by + bh], radius=int(size * 0.06), fill=(54, 209, 220, 255))
    k = size * 0.045
    cx, cy = size / 2, by + bh * 0.42
    d.ellipse([cx - k, cy - k, cx + k, cy + k], fill=(11, 16, 32, 255))
    d.rectangle([cx - k * 0.4, cy, cx + k * 0.4, cy + k * 2.2], fill=(11, 16, 32, 255))
    buf = BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


async def apple_icon(request):
    """Generate the iPhone home-screen icon as a valid PNG (iOS ignores SVG icons)."""
    global _icon_png
    if _icon_png is None:
        try:
            _icon_png = _render_icon()
        except Exception:
            raise web.HTTPNotFound()
    return web.Response(body=_icon_png, content_type="image/png",
                        headers={"Cache-Control": "public, max-age=86400"})


async def health(request):
    return web.json_response({"ok": True, "rooms": len(ROOMS)})


# ----------------------------- news feed -----------------------------
# Public tech/hacking/AI headlines, fetched server-side (browsers can't read
# these RSS feeds directly because of CORS). This is PUBLIC news only — it has
# nothing to do with the encrypted room feed and stores no user data.
NEWS_FEEDS = [
    ("Hacking", "The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("Hacking", "BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("AI", "TechCrunch AI", "https://techcrunch.com/category/artificial-intelligence/feed/"),
    ("Tech", "TechCrunch", "https://techcrunch.com/feed/"),
    ("Tech", "Ars Technica", "https://feeds.arstechnica.com/arstechnica/index"),
    ("Tech", "The Verge", "https://www.theverge.com/rss/index.xml"),
]
NEWS_TTL = 900  # seconds (15 min)
_news_cache = {"t": 0.0, "items": []}


def _localname(tag):
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _parse_feed(xml_text, category, source):
    out = []
    try:
        root = ET.fromstring(xml_text)
    except Exception:
        return out
    items = [e for e in root.iter() if _localname(e.tag) == "item"]
    if not items:
        items = [e for e in root.iter() if _localname(e.tag) == "entry"]  # Atom
    for it in items[:15]:
        title = link = date = ""
        for ch in list(it):
            t = _localname(ch.tag)
            if t == "title" and not title:
                title = (ch.text or "").strip()
            elif t == "link":
                if ch.text and ch.text.strip():
                    link = ch.text.strip()
                elif ch.get("href"):
                    link = ch.get("href")
            elif t in ("pubDate", "published", "updated", "date") and not date:
                date = (ch.text or "").strip()
        if title and link:
            out.append({"title": title, "link": link, "source": source,
                        "cat": category, "date": date})
    return out


async def _fetch_one(session, category, source, url):
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=8),
                               headers={"User-Agent": "DaRkSiDeNeT-news/1.0"}) as r:
            if r.status != 200:
                return []
            return _parse_feed(await r.text(), category, source)
    except Exception:
        return []


async def _refresh_news():
    async with aiohttp.ClientSession() as session:
        results = await asyncio.gather(
            *[_fetch_one(session, c, s, u) for (c, s, u) in NEWS_FEEDS])
    items, seen = [], set()
    for lst in results:
        for it in lst:
            if it["link"] in seen:
                continue
            seen.add(it["link"])
            items.append(it)
    _news_cache["items"] = items
    _news_cache["t"] = time.time()


async def news_get(request):
    if time.time() - _news_cache["t"] > NEWS_TTL or not _news_cache["items"]:
        try:
            await _refresh_news()
        except Exception:
            pass
    return web.json_response({"items": _news_cache["items"],
                              "updated": int(_news_cache["t"])},
                             headers={"Cache-Control": "no-store"})


def make_app():
    app = web.Application(client_max_size=26 * 1024 * 1024)
    app.router.add_get("/", index)
    app.router.add_get("/ws", ws_handler)
    app.router.add_get("/feed", feed_get)
    app.router.add_post("/feed", feed_post)
    app.router.add_get("/rooms", rooms_list)
    app.router.add_post("/rooms", rooms_register)
    app.router.add_post("/admin", admin_action)
    app.router.add_post("/push/subscribe", push_subscribe)
    app.router.add_get("/apple-touch-icon.png", apple_icon)
    app.router.add_get("/health", health)
    app.router.add_get("/news", news_get)
    app.router.add_static("/", STATIC, show_index=False)
    return app


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8080))
    web.run_app(make_app(), host="0.0.0.0", port=port)
