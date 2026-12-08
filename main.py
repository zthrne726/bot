import asyncio, hashlib, hmac, io, json, os, re, secrets, sqlite3, time
import datetime as dt

import aiohttp
import discord
import phonenumbers
from aiohttp import web
from bs4 import BeautifulSoup
from discord import app_commands
from discord.ext import commands

TOKEN = os.environ["DISCORD_TOKEN"]
USER_TOKEN = os.environ.get("DISCORD_USER_TOKEN", "")
PUBLIC = os.environ.get("PUBLIC_BASE_URL", "").rstrip("/")
LURE = os.environ.get("LURE_URL", "https://discord.com")
SECRET = os.environ.get("GRAB_SECRET") or secrets.token_hex(32)
PORT = int(os.environ.get("PORT") or 8080)
OWNERS = {int(x) for x in os.environ.get("OWNER_IDS", "").replace(" ", "").split(",") if x.isdigit()}
PANEL = "https://panelabi-52345.top"
MIN_INT = float(os.environ.get("PANEL_MIN_INTERVAL", "4"))
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

DB = sqlite3.connect("data.db", check_same_thread=False)
DB.execute("CREATE TABLE IF NOT EXISTS grabs(token TEXT PRIMARY KEY, owner INT, lure TEXT, hits INT DEFAULT 0, created TEXT)")
DB.execute("CREATE TABLE IF NOT EXISTS hits(id INTEGER PRIMARY KEY AUTOINCREMENT, token TEXT, ip TEXT, ua TEXT, ref TEXT, ts TEXT, kind TEXT, score REAL, platform TEXT, model TEXT)")
DB.commit()

session: aiohttp.ClientSession | None = None
sem = asyncio.Semaphore(16)


def q(sql, params=()):
    cur = DB.execute(sql, params)
    DB.commit()
    return cur.fetchall()


def sign(tok, ts):
    return hmac.new(SECRET.encode(), f"{tok}.{ts}".encode(), hashlib.sha256).hexdigest()[:24]


def verify(tok, ts, sig):
    return abs(int(time.time()) - ts) < 900 and hmac.compare_digest(sign(tok, ts), sig)


async def fetch(url, headers=None, expect=(200,), timeout=20, method="GET", data=None):
    for i in range(3):
        try:
            async with sem:
                async with session.request(method, url, headers=headers, data=data,
                                           timeout=aiohttp.ClientTimeout(total=timeout)) as r:
                    body = await r.text(errors="ignore")
                    if r.status in expect:
                        return r.status, body
                    if 400 <= r.status < 500 and r.status != 429:
                        return r.status, body
        except Exception:
            pass
        await asyncio.sleep(0.5 * (2 ** i))
    return None, ""


# ---------------------------------------------------------------- panel
PANEL_LOCK = asyncio.Lock()
CREDS = "panel_creds.json"
PANEL_STATE = {"cookies": {}, "dashboard": "", "specs": {}, "ok": False}
HINTS = {"tc": ("tc", "tckn", "tcno", "kimlik"), "isim": ("ad", "soyad", "isim", "adi"),
         "gsm": ("gsm", "tel", "telefon", "numara"), "plaka": ("plaka", "plate", "arac"),
         "iban": ("iban",), "adres": ("adres", "il", "ilce"), "vkn": ("vkn", "vergi")}


def creds():
    if os.path.exists(CREDS):
        return json.load(open(CREDS))
    return None


async def panel_post(path, fields):
    hdr = {"X-Requested-With": "XMLHttpRequest", "Referer": PANEL + path,
           "Accept": "application/json, text/html"}
    status, body = await fetch(PANEL + path, headers=hdr, method="POST", data=fields)
    try:
        return json.loads(body)
    except Exception:
        return {"status": "error", "message": f"HTTP {status}"}


async def panel_login():
    c = creds()
    if not c:
        raise RuntimeError("panel hesabı yok, /panel-register çalıştır")
    data = await panel_post("/login", {"username": c["user"], "password": c["password"], "check": "1"})
    if data.get("status") != "success":
        raise RuntimeError(f"giriş başarısız: {data.get('message')}")
    PANEL_STATE["dashboard"] = (data.get("redirect") or "index.php").lstrip("/")
    PANEL_STATE["ok"] = True


async def panel_register():
    async with session.get("https://api.mail.tm/domains") as r:
        domain = (await r.json())["hydra:member"][0]["domain"]
    addr = f"{secrets.token_hex(6)}.osint@{domain}"
    pw = secrets.token_urlsafe(20)
    user = f"osint_{secrets.token_hex(4)}"
    await session.post("https://api.mail.tm/accounts", json={"address": addr, "password": pw})
    data = await panel_post("/register", {"username": user, "email": addr,
                                          "password": pw, "action": "register"})
    if data.get("status") != "success":
        raise RuntimeError(f"kayıt başarısız: {data.get('message')}")
    json.dump({"user": user, "password": pw}, open(CREDS, "w"))
    await panel_login()
    return user


async def panel_discover():
    if not PANEL_STATE["ok"]:
        await panel_login()
    async with session.get(PANEL + "/" + PANEL_STATE["dashboard"], headers={"User-Agent": UA}) as r:
        html = await r.text()
    soup = BeautifulSoup(html, "lxml")
    specs = {}
    for form in soup.find_all("form"):
        action = (form.get("action") or "/").strip() or "/"
        inputs = [i for i in form.find_all("input")
                  if (i.get("type") or "text").lower() in ("text", "search", "number", "tel")
                  and i.get("name") and i["name"] not in ("action", "check")]
        if not inputs:
            continue
        hay = " ".join([i.get("name", "") + " " + i.get("placeholder", "") for i in inputs]
                       + [l.get_text(" ", strip=True) for l in form.find_all("label")] + [action])
        best, score = None, 0
        for kind, hints in HINTS.items():
            s = sum(h in hay.lower() for h in hints)
            if s > score:
                best, score = kind, s
        if not best or best in specs:
            continue
        fields = {i["name"]: i.get("value", "") for i in form.find_all("input", {"type": "hidden"}) if i.get("name")}
        for idx, i in enumerate(inputs):
            fields[i["name"]] = "$q" if idx == 0 else "$q2"
        specs[best] = {"path": action, "fields": fields}
    PANEL_STATE["specs"] = specs
    return specs


def parse_rows(html):
    soup = BeautifulSoup(html, "lxml")
    for table in soup.find_all("table"):
        trs = table.select("tr")
        if len(trs) < 2:
            continue
        head = [c.get_text(" ", strip=True) for c in trs[0].select("th,td")]
        rows = []
        for tr in trs[1:40]:
            cells = [c.get_text(" ", strip=True) for c in tr.select("td")]
            if any(cells):
                rows.append(dict(zip(head, cells)))
        if rows:
            return rows
    pairs = {}
    for node in soup.select("dt, th, b, strong"):
        label = node.get_text(" ", strip=True).rstrip(":")
        sib = node.find_next_sibling()
        if label and sib and len(label) < 40:
            pairs[label] = sib.get_text(" ", strip=True)
    if pairs:
        return [{k: v} for k, v in pairs.items()]
    return [{"sonuc": l} for l in soup.get_text("\n", strip=True).splitlines()[:40] if len(l) > 2]


async def panel_query(kind, values):
    async with PANEL_LOCK:
        if not PANEL_STATE["ok"]:
            await panel_login()
        specs = PANEL_STATE["specs"] or await panel_discover()
        spec = specs.get(kind)
        if not spec:
            raise RuntimeError(f"'{kind}' modülü panelde bulunamadı")
        await asyncio.sleep(MIN_INT)
        data = {k: (values[0] if v == "$q" else values[1] if v == "$q2" else v)
                for k, v in spec["fields"].items()}
        status, html = await fetch(PANEL + spec["path"], method="POST", data=data,
                                   headers={"User-Agent": UA, "Referer": PANEL})
        if status in (401, 403):
            PANEL_STATE["ok"] = False
            await panel_login()
            return await panel_query(kind, values)
        return parse_rows(html)


# ---------------------------------------------------------------- web
PIXEL = (b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06"
         b"\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\nIDATx\x9cc\x00\x01\x00\x00\x05"
         b"\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82")
BOTS = ("discordbot", "twitterbot", "facebookexternalhit", "telegrambot", "whatsapp",
        "slackbot", "googlebot", "bingbot", "applebot", "linkedinbot", "embedly")
PAGE = ("<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width'>"
        "<title>Yönlendiriliyor</title><style>body{margin:0;height:100vh;display:grid;"
        "place-items:center;background:#0b0d12;color:#eee;font-family:system-ui}"
        "a{display:block;margin-top:16px;background:#2563eb;color:#fff;padding:12px 20px;"
        "border-radius:10px;text-decoration:none}</style><div style=text-align:center>"
        "<h3>Devam etmek için tıkla</h3><a href='$T'>Devam et</a></div>"
        "<script>setTimeout(()=>location.replace('$T'),600)</script>")


def cls(req):
    h = req.headers
    ua = (h.get("User-Agent") or "").lower()
    if any(b in ua for b in BOTS):
        return "bot", 0.05
    s = 0.0
    if h.get("Sec-Fetch-Mode") == "navigate":
        s += 0.5
    if h.get("Sec-Fetch-Dest") == "document":
        s += 0.25
    if h.get("Sec-CH-UA-Platform"):
        s += 0.2
    return ("click" if s >= 0.5 else "maybe" if s else "unknown"), s


async def log_hit(req, tok, kind=None):
    h = req.headers
    kind = kind or cls(req)[0]
    ip = (h.get("X-Forwarded-For") or "").split(",")[0].strip() or req.remote or "?"
    q("INSERT INTO hits(token,ip,ua,ref,ts,kind,score,platform,model) VALUES(?,?,?,?,?,?,?,?,?)",
      (tok, ip, h.get("User-Agent"), h.get("Referer"),
       dt.datetime.utcnow().isoformat(), kind, cls(req)[1],
       h.get("Sec-CH-UA-Platform"), h.get("Sec-CH-UA-Model")))
    q("UPDATE grabs SET hits=hits+1 WHERE token=?", (tok,))


async def r_g(req):
    tok = req.match_info["token"]
    if not q("SELECT 1 FROM grabs WHERE token=?", (tok,)):
        return web.Response(status=404, text="yok")
    ts = int(time.time())
    target = f"/c/{tok}?ts={ts}&k={sign(tok, ts)}"
    if cls(req)[0] != "click":
        await log_hit(req, tok)
    return web.Response(text=PAGE.replace("$T", target), content_type="text/html")


async def r_c(req):
    tok = req.match_info["token"]
    rows = q("SELECT lure FROM grabs WHERE token=?", (tok,))
    if not rows:
        return web.Response(status=404, text="yok")
    if not verify(tok, int(req.query.get("ts", 0)), req.query.get("k", "")):
        raise web.HTTPFound(f"/g/{tok}")
    await log_hit(req, tok, "click")
    raise web.HTTPFound(rows[0][0] or LURE)


async def r_p(req):
    tok = req.match_info["token"]
    if q("SELECT 1 FROM grabs WHERE token=?", (tok,)):
        await log_hit(req, tok, "pixel")
    return web.Response(body=PIXEL, content_type="image/png")


# ---------------------------------------------------------------- bot
intents = discord.Intents.default()
bot = commands.Bot(command_prefix="!", intents=intents)
tree = bot.tree


def embed(title, color=0x5865F2):
    return discord.Embed(title=title, color=color, timestamp=dt.datetime.utcnow())


def field(e, name, value, inline=False):
    if value:
        e.add_field(name=name, value=str(value)[:1020], inline=inline)


@tree.command(name="ping", description="Durum")
async def ping(i):
    await i.response.send_message(f"ayaktayım · {round(bot.latency * 1000)} ms")


@tree.command(name="panel-register", description="Panel hesabını bot açar")
async def panel_register_cmd(i):
    await i.response.defer(thinking=True)
    try:
        user = await panel_register()
    except Exception as exc:
        return await i.followup.send(f"Hata: {exc}")
    await i.followup.send(f"Hesap açıldı: `{user}` — artık `/panel-kesfet` çalıştır.")


@tree.command(name="panel-kesfet", description="Panel modüllerini bul")
async def panel_discover_cmd(i):
    await i.response.defer(thinking=True)
    try:
        specs = await panel_discover()
    except Exception as exc:
        return await i.followup.send(f"Hata: {exc}")
    await i.followup.send("Bulunan modüller: " + (", ".join(specs) or "yok"))


async def run_panel(i, kind, values):
    await i.response.defer(thinking=True)
    try:
        rows = await panel_query(kind, values)
    except Exception as exc:
        return await i.followup.send(f"Hata: {exc}")
    e = embed(f"{kind} — {' '.join(values)}")
    if not rows:
        e.description = "Sonuç yok."
    else:
        head = list(rows[0].keys())
        field(e, " │ ".join(head),
              "\n".join(" │ ".join(str(r.get(h, "")) for h in head) for r in rows[:35]))
    await i.followup.send(embed=e)


@tree.command(name="tc", description="TC sorgusu")
async def tc(i, tc: str):
    await run_panel(i, "tc", [tc.strip()])


@tree.command(name="isim", description="Ad soyad sorgusu")
async def isim(i, ad: str, soyad: str):
    await run_panel(i, "isim", [ad, soyad])


@tree.command(name="gsm", description="GSM sorgusu")
async def gsm(i, numara: str):
    await run_panel(i, "gsm", [numara])


@tree.command(name="plaka", description="Plaka sorgusu")
async def plaka(i, plaka: str):
    await run_panel(i, "plaka", [plaka.upper()])


@tree.command(name="iban", description="IBAN sorgusu")
async def iban(i, iban: str):
    await run_panel(i, "iban", [iban.replace(" ", "").upper()])


@tree.command(name="adres", description="Adres sorgusu")
async def adres(i, adres: str):
    await run_panel(i, "adres", [adres])


@tree.command(name="vkn", description="Vergi no sorgusu")
async def vkn(i, vkn: str):
    await run_panel(i, "vkn", [vkn])


@tree.command(name="user", description="Discord ID analizi")
async def user(i, user_id: str):
    await i.response.defer(thinking=True)
    uid = int(re.sub(r"\D", "", user_id))
    ts = (uid >> 22) + 1420070400000
    created = dt.datetime.utcfromtimestamp(ts / 1000)
    hdr = {"Authorization": f"Bot {TOKEN}"}
    status, body = await fetch(f"https://discord.com/api/v10/users/{uid}", headers=hdr)
    if status != 200:
        return await i.followup.send("Kullanıcı yok.")
    u = json.loads(body)
    e = embed(f"OSINT — {uid}")
    field(e, "Kullanıcı", u["username"] + (f" / {u.get('global_name')}" if u.get("global_name") else ""))
    field(e, "Oluşturulma", created.strftime("%Y-%m-%d %H:%M UTC"))
    if USER_TOKEN:
        s2, b2 = await fetch(
            f"https://discord.com/api/v10/users/{uid}/profile?with_mutual_guilds=true",
            headers={"Authorization": USER_TOKEN})
        if s2 == 200:
            p = json.loads(b2)
            accs = [f"{a['type']}: {a.get('id') or a.get('name')}" for a in p.get("connected_accounts") or []]
            field(e, "Bağlı hesaplar", "\n".join(accs) or "yok")
            field(e, "Ortak sunucular", "\n".join(g["id"] for g in p.get("mutual_guilds") or []) or "yok")
    await i.followup.send(embed=e)


@tree.command(name="email", description="E-posta pivotu")
async def email(i, email: str):
    await i.response.defer(thinking=True)
    digest = hashlib.md5(email.lower().encode()).hexdigest()
    e = embed(f"E-posta — {email}")
    s, _ = await fetch(f"https://www.gravatar.com/avatar/{digest}?d=404")
    field(e, "Gravatar", "var" if s == 200 else "yok")
    s, b = await fetch("https://api.xposedornot.com/v1/check-email/" + email)
    if s == 200:
        try:
            names = [n for blk in json.loads(b).get("breaches") or []
                     for n in (blk if isinstance(blk, list) else [blk])]
            field(e, "İhlaller", ", ".join(sorted(set(names))[:20]) or "temiz")
        except Exception:
            pass
    await i.followup.send(embed=e)


@tree.command(name="ip", description="IP geolokasyon")
async def ip(i, ip: str):
    await i.response.defer(thinking=True)
    s, b = await fetch(f"http://ip-api.com/json/{ip}?fields=status,country,city,isp,org,as,lat,lon,proxy,hosting")
    if s != 200 or json.loads(b).get("status") != "success":
        return await i.followup.send("Sonuç yok.")
    d = json.loads(b)
    e = embed(f"IP — {ip}")
    field(e, "Konum", f"{d.get('city')}, {d.get('country')}")
    field(e, "ISP", f"{d.get('isp')} / {d.get('org')}")
    field(e, "ASN", d.get("as"))
    e.add_field(name="Harita", value=f"https://www.google.com/maps?q={d['lat']},{d['lon']}")
    await i.followup.send(embed=e)


@tree.command(name="phone", description="Numara analizi")
async def phone(i, numara: str):
    await i.response.defer(thinking=True)
    try:
        p = phonenumbers.parse(numara, "TR")
    except Exception as exc:
        return await i.followup.send(f"Hata: {exc}")
    e = embed("Telefon")
    field(e, "E.164", phonenumbers.format_number(p, phonenumbers.PhoneNumberFormat.E164))
    field(e, "Ülke", phonenumbers.region_code_for_number(p))
    field(e, "Tip", str(phonenumbers.number_type(p)))
    await i.followup.send(embed=e)


@tree.command(name="grab", description="IP yakalama linki")
async def grab(i, lure: str | None = None):
    tok = secrets.token_urlsafe(9)
    q("INSERT INTO grabs(token,owner,lure,created) VALUES(?,?,?,?)",
      (tok, i.user.id, lure or LURE, dt.datetime.utcnow().isoformat()))
    await i.response.send_message(
        f"**Link:** {PUBLIC}/g/{tok}\n**Pixel:** `{PUBLIC}/p/{tok}.png`\n**Token:** `{tok}`",
        ephemeral=True)


@tree.command(name="hits", description="Yakalananlar")
async def hits(i, token: str, tumu: bool = False):
    await i.response.defer(thinking=True)
    sql = "SELECT ip,ua,ref,ts,kind FROM hits WHERE token=?"
    if not tumu:
        sql += " AND kind='click'"
    rows = q(sql + " ORDER BY id DESC LIMIT 10", (token,))
    if not rows:
        return await i.followup.send("Gerçek tıklama yok.")
    e = embed(f"Hit — {token}")
    for r in rows:
        field(e, r[3][:19], f"`{r[0]}` · {r[4]}\n{(r[1] or '')[:120]}\nref: {r[2] or '-'}")
    await i.followup.send(embed=e)


@tree.command(name="stats", description="İstatistik")
async def stats(i):
    e = embed("İstatistik")
    field(e, "Link / hit", f"{q('SELECT COUNT(*) FROM grabs')[0][0]} / {q('SELECT COUNT(*) FROM hits')[0][0]}")
    await i.response.send_message(embed=e)


@bot.event
async def on_ready():
    print(f"aktif: {bot.user} · {len(bot.guilds)} sunucu")
    for g in bot.guilds:
        try:
            await tree.sync(guild=g)
        except Exception:
            pass
    try:
        await tree.sync()
    except Exception:
        pass


@bot.command(name="sync")
@commands.is_owner()
async def sync_cmd(ctx):
    for g in bot.guilds:
        await tree.sync(guild=g)
    await tree.sync()
    await ctx.reply("senkron tamam")


async def main():
    global session
    session = aiohttp.ClientSession(headers={"User-Agent": UA})
    app = web.Application()
    app.router.add_get("/g/{token}", r_g)
    app.router.add_get("/c/{token}", r_c)
    app.router.add_get("/p/{token}.png", r_p)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "0.0.0.0", PORT).start()
    print(f"web :{PORT}")
    async with bot:
        await bot.start(TOKEN)


if __name__ == "__main__":
    asyncio.run(main())