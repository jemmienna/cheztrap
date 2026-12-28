"""Opens one web page and prints what it shows, as JSON. home.py runs this as a separate program, so a page that's slow, huge or
crashes it can't hurt the website.

Visitors choose the address, so it must never reach anything private, like this server's own network. Every address, including
each redirect, is looked up once, checked to be public, and then that exact address is used, so it can't change in between.
Scripts on the page aren't run, and nothing is ever clicked, typed or saved.
"""
import http.client, ipaddress, json, re, resource, socket, ssl, sys, time, zlib
from urllib.parse import quote, urljoin, urlparse

MAX_SECONDS = 7                 # for everything; home.py stops it a little later if it's still going
MAX_REDIRECTS = 5
MAX_SIZE = 1_000_000            # bytes of the page that are read, before and after unzipping
PORTS = (80, 443)
HEADERS = {"User-Agent": "Mozilla/5.0 (compatible; Cheztrap/1.0; +https://cheztrap.com)", "Accept": "text/html",
           "Accept-Language": "en", "Accept-Encoding": "gzip", "Connection": "close"}

class CantRead(Exception):
    pass

# only IPv4: some IPv6 addresses are really private IPv4 ones in disguise
def public_address(host):
    addresses = {info[4][0] for info in socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)}
    for address in addresses:
        ip = ipaddress.ip_address(address)
        if not ip.is_global or ip.is_multicast or ip.is_reserved:
            raise CantRead("not a public address")
    return sorted(addresses)[0]

# one request, without following redirects. Returns (status, headers, body)
def get(url, deadline):
    parsed = urlparse(url)
    secure = parsed.scheme == "https"
    port = parsed.port or (443 if secure else 80)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or port not in PORTS:
        raise CantRead("not a normal web address")
    host = parsed.hostname.encode("idna").decode()
    left = lambda: max(0.1, min(4, deadline - time.monotonic()))
    connection = http.client.HTTPConnection(host, port)
    connection.sock = socket.create_connection((public_address(host), port), timeout=left())
    try:
        if secure:
            import certifi
            connection.sock = ssl.create_default_context(cafile=certifi.where()).wrap_socket(connection.sock, server_hostname=host)
        path = quote(parsed.path or "/", safe="/%:@!$&'()*+,;=~-._") + ("?" + quote(parsed.query, safe="/%:@!$&'()*+,;=~-._?") if parsed.query else "")
        connection.request("GET", path, headers={"Host": host if parsed.port is None else f"{host}:{port}", **HEADERS})
        response = connection.getresponse()
        body = b""
        while len(body) < MAX_SIZE and time.monotonic() < deadline:
            chunk = response.read1(65536)
            if not chunk:
                break
            body += chunk
        encoding = response.headers.get("Content-Encoding", "").lower()
        if encoding == "gzip":
            body = zlib.decompressobj(47).decompress(body, MAX_SIZE)
        elif encoding not in ("", "identity"):
            raise CantRead("unknown encoding")
        return response.status, response.headers, body
    finally:
        connection.close()

def tidy(text, length):
    return re.sub(r"\s+", " ", text or "").strip()[:length]

HIDDEN = re.compile(r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?![.\d])|opacity\s*:\s*0(?![.\d])", re.IGNORECASE)

# the same things the extension sends: title, description, visible text, and where forms send what you type
def describe(url, body, charset=None):
    from bs4 import BeautifulSoup
    page = BeautifulSoup(body, "html.parser", from_encoding=charset)
    meta = page.find("meta", attrs={"name": re.compile("^description$", re.IGNORECASE)})
    description = meta.get("content") if meta else ""
    title = page.title.get_text() if page.title else ""
    forms = []
    for form in page.find_all("form")[:10]:
        try:
            action = urljoin(url, form.get("action") or "")
        except ValueError:
            action = ""
        forms.append({"action": action[:500], "has_password": form.find("input", type=re.compile("^password$", re.IGNORECASE)) is not None})
    if not any(form["has_password"] for form in forms) and page.find("input", type=re.compile("^password$", re.IGNORECASE)):
        forms.append({"action": url[:500], "has_password": True}) # a password box outside any form
    # people can't see these, so they mustn't influence the verdict. (Text hidden by a stylesheet isn't caught)
    unseen = ("script", "style", "noscript", "template", "head", "svg", "iframe")
    for tag in page.find_all(lambda t: t.name in unseen or t.has_attr("hidden") or HIDDEN.search(str(t.get("style") or ""))):
        if not tag.decomposed: # it may have been inside one that's already gone
            tag.decompose()
    return {"url": url[:2000], "title": tidy(title, 200), "description": tidy(description, 300),
            "text": tidy(page.get_text(" "), 4000), "forms": forms}

def read(url):
    deadline = time.monotonic() + MAX_SECONDS
    for _ in range(MAX_REDIRECTS + 1):
        status, headers, body = get(url, deadline)
        if status in (301, 302, 303, 307, 308) and headers.get("Location"):
            url = urljoin(url, headers["Location"])
            continue
        if status != 200 or headers.get_content_type() not in ("text/html", "application/xhtml+xml"):
            raise CantRead(f"status {status}")
        return describe(url, body, headers.get_content_charset())
    raise CantRead("too many redirects")

# an address typed without http(s):// is tried securely first, like browsers do
def read_typed(address):
    if re.match(r"https?://", address, re.IGNORECASE):
        return read(address)
    try:
        return read("https://" + address)
    except (OSError, http.client.HTTPException):
        return read("http://" + address)

if __name__ == "__main__":
    for kind, amount in ((resource.RLIMIT_CPU, 5), (resource.RLIMIT_AS, 512 * 1024 * 1024), (resource.RLIMIT_FSIZE, 0)):
        try:
            resource.setrlimit(kind, (amount, amount))
        except (ValueError, OSError):   # macOS doesn't allow the memory limit
            pass
    try:
        print(json.dumps(read_typed(sys.stdin.read())))
    except Exception as error:
        print(json.dumps({"error": type(error).__name__}))
