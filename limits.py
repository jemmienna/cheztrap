"""Daily limits per person, a spending cap for everyone together, and a cache of recent website results.

Everything is kept in one small SQLite file, so it survives restarts and is shared by all of the server's processes.
It never holds email contents, web addresses or IP addresses: people and websites are stored as one-way codes.
Days and months are in UTC.
"""
import hashlib, hmac, ipaddress, json, logging, math, os, secrets, sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

from dotenv import load_dotenv

load_dotenv()

# a mistyped setting stops the server from starting, instead of quietly turning a limit off
def setting(name, default):
    value = float(os.getenv(name) or default)
    if not (math.isfinite(value) and value >= 0):
        raise ValueError(f"{name} must be a number that is 0 or more")
    return value

CHECKS_PER_DAY = {'website': int(setting('WEBSITE_CHECKS_PER_DAY', 10)), 'extension': int(setting('EXTENSION_CHECKS_PER_DAY', 30))}
DOLLARS_PER_DAY = setting('SPENDING_CAP_PER_DAY', 2)
DOLLARS_PER_MONTH = setting('SPENDING_CAP_PER_MONTH', 20)
CACHE_HOURS = setting('CACHE_HOURS', 6)
# dollars per million tokens for gpt-6-luna on the fast tier. Input is $0.20, or $0.25 when OpenAI also stores it in its own
# cache, so the higher price is used. Change these if the model or tier changes
INPUT_PRICE = setting('AI_INPUT_PRICE', 0.25)
OUTPUT_PRICE = setting('AI_OUTPUT_PRICE', 1.00)
MAX_ANSWER_TOKENS = 4000 # the longest answer one AI call may give, so one call can't cost much
MAX_IMAGE_TOKENS = 5000 # a high guess for one picture, only used until the real number is known

DATABASE = os.getenv('USAGE_DB') or os.path.join(os.path.dirname(os.path.abspath(__file__)), 'usage.db')

class SpendingCapReached(RuntimeError):
    """No paid call was made, because it could have gone over the cap."""

class LimitsUnavailable(RuntimeError):
    """The usage file can't be read or written, so nothing paid may run."""

def now():
    return datetime.now(timezone.utc)

def today():
    return now().date().isoformat()

# one change at a time, across threads and processes. Anything unfinished is undone when the connection closes
@contextmanager
def database():
    try:
        connection = sqlite3.connect(DATABASE, timeout=10, isolation_level=None)
    except sqlite3.Error as error:
        raise LimitsUnavailable(str(error))
    try:
        connection.execute("BEGIN IMMEDIATE")
        yield connection
        connection.execute("COMMIT")
    except sqlite3.Error as error:
        raise LimitsUnavailable(str(error))
    finally:
        connection.close()

def set_up():
    with database() as db:
        db.execute("CREATE TABLE IF NOT EXISTS checks (day TEXT, person TEXT, kind TEXT, used INTEGER, PRIMARY KEY (day, person, kind))")
        db.execute("CREATE TABLE IF NOT EXISTS daily_key (day TEXT PRIMARY KEY, value TEXT)")
        db.execute("CREATE TABLE IF NOT EXISTS spending (day TEXT PRIMARY KEY, dollars REAL)")
        db.execute("CREATE TABLE IF NOT EXISTS cache (key TEXT PRIMARY KEY, expires REAL, result TEXT)")
    os.chmod(DATABASE, 0o600)

set_up()

# ---- who is asking ----

# https://www.cloudflare.com/ips/
CLOUDFLARE = [ipaddress.ip_network(n) for n in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22", "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32",
    "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32")]

def read_ip(text):
    try:
        ip = ipaddress.ip_address((text or "").strip())
    except ValueError:
        return None
    return getattr(ip, 'ipv4_mapped', None) or ip

# The visitor's real address. Requests come through Cloudflare, then our own nginx. Anyone can type these headers, so each is
# only believed when it was added by the step before it: X-Real-IP from nginx (a private address), CF-Connecting-IP from Cloudflare
def visitor_ip(request):
    ip = read_ip(request.remote_addr)
    if ip and ip.is_private:
        ip = read_ip(request.headers.get('X-Real-IP')) or ip
    if ip and any(ip in network for network in CLOUDFLARE):
        ip = read_ip(request.headers.get('CF-Connecting-IP')) or ip
    return ip

# (kind, address). Chrome adds the Origin header itself, and a website can't fake it. Anything unclear gets the smaller limit
def visitor(request):
    kind = 'extension' if request.headers.get('Origin', '').startswith('chrome-extension://') else 'website'
    ip = visitor_ip(request)
    if ip is None:
        return kind, 'unknown'
    # one home gets a whole block of IPv6 addresses, so the block counts as one person
    return kind, str(ipaddress.ip_network((ip, 64), strict=False) if ip.version == 6 else ip)

# a one-way code for the address. The key is random and deleted the next day, so old codes can't be traced or linked together
def person_code(db, day, address):
    db.execute("INSERT OR IGNORE INTO daily_key VALUES (?, ?)", (day, secrets.token_hex(32)))
    key = db.execute("SELECT value FROM daily_key WHERE day = ?", (day,)).fetchone()[0]
    return hmac.new(key.encode(), address.encode(), hashlib.sha256).hexdigest()

# ---- checks per person ----

def usage(kind, used):
    tomorrow = datetime.combine(now().date() + timedelta(days=1), datetime.min.time(), timezone.utc)
    limit = CHECKS_PER_DAY[kind]
    return {'limit': limit, 'remaining': max(0, limit - used),
            'resets_in_hours': math.ceil((tomorrow - now()).total_seconds() / 3600)}

# uses up one check. Returns (ticket, usage); the ticket is None when there are none left, and can be given to give_back()
def take_check(who):
    kind, address = who
    day = today()
    with database() as db:
        db.execute("DELETE FROM checks WHERE day < ?", (day,))
        db.execute("DELETE FROM daily_key WHERE day < ?", (day,))
        person = person_code(db, day, address)
        row = db.execute("SELECT used FROM checks WHERE day = ? AND person = ? AND kind = ?", (day, person, kind)).fetchone()
        used = row[0] if row else 0
        if used >= CHECKS_PER_DAY[kind]:
            return None, usage(kind, used)
        db.execute("INSERT OR REPLACE INTO checks VALUES (?, ?, ?, ?)", (day, person, kind, used + 1))
    return (day, person, kind), usage(kind, used + 1)

# for a check that failed before costing anything
def give_back(ticket):
    try:
        with database() as db:
            db.execute("UPDATE checks SET used = used - 1 WHERE day = ? AND person = ? AND kind = ? AND used > 0", ticket)
            row = db.execute("SELECT used FROM checks WHERE day = ? AND person = ? AND kind = ?", ticket).fetchone()
        return usage(ticket[2], row[0] if row else 0)
    except LimitsUnavailable:
        logging.exception("Couldn't give a check back")
        return None

def current_usage(who):
    kind, address = who
    day = today()
    with database() as db:
        row = db.execute("SELECT used FROM checks WHERE day = ? AND person = ? AND kind = ?",
                         (day, person_code(db, day, address), kind)).fetchone()
    return usage(kind, row[0] if row else 0)

# ---- the spending cap ----

def price(input_tokens, output_tokens):
    return (input_tokens * INPUT_PRICE + output_tokens * OUTPUT_PRICE) / 1_000_000

# Sets aside the most this AI call could cost, before it's made. Adding up and setting aside happen in one step, so calls
# made at the same moment can't slip past the cap together
def reserve(prompt, pictures=0):
    # real text is about 4 bytes per token; 2 leaves room for other languages and symbols
    dollars = price(len(prompt.encode()) / 2 + pictures * MAX_IMAGE_TOKENS, MAX_ANSWER_TOKENS)
    day = today()
    with database() as db:
        spent_today = db.execute("SELECT COALESCE(SUM(dollars), 0) FROM spending WHERE day = ?", (day,)).fetchone()[0]
        spent_month = db.execute("SELECT COALESCE(SUM(dollars), 0) FROM spending WHERE day LIKE ?", (day[:7] + '%',)).fetchone()[0]
        if spent_today + dollars > DOLLARS_PER_DAY or spent_month + dollars > DOLLARS_PER_MONTH:
            raise SpendingCapReached("the spending cap was reached")
        db.execute("INSERT INTO spending VALUES (?, ?) ON CONFLICT(day) DO UPDATE SET dollars = dollars + excluded.dollars", (day, dollars))
    return day, dollars

# swaps the amount set aside for what the call really cost. If this fails, the higher amount simply stays
def settle(reservation, dollars):
    day, reserved = reservation
    try:
        with database() as db:
            db.execute("UPDATE spending SET dollars = MAX(0, dollars + ?) WHERE day = ?", (dollars - reserved, day))
    except LimitsUnavailable:
        logging.exception("Couldn't record what an AI call cost")

# ---- recent website results ----

# The key covers everything the answer depends on, including the page's text. With only the address, someone could send a
# made-up harmless page for a scam site and have everyone else told that the site is safe
def cache_key(*parts):
    return hashlib.sha256(json.dumps(parts).encode()).hexdigest()

def cached(key):
    try:
        with database() as db:
            row = db.execute("SELECT result FROM cache WHERE key = ? AND expires > ?", (key, now().timestamp())).fetchone()
        return json.loads(row[0]) if row else None
    except LimitsUnavailable:
        return None

def remember(key, result):
    try:
        with database() as db:
            db.execute("DELETE FROM cache WHERE expires <= ?", (now().timestamp(),))
            db.execute("INSERT OR REPLACE INTO cache VALUES (?, ?, ?)",
                       (key, now().timestamp() + CACHE_HOURS * 3600, json.dumps(result)))
    except LimitsUnavailable:
        logging.exception("Couldn't save a result")
