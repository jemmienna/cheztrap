"""Checks that personal details are removed from emails before OpenAI sees them. The AI is faked, so it's free.

Run from the project folder:  venv/bin/python tests/email_privacy_test.py
"""
import contextlib, io, json, logging, os, sys, time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import no_limits, home
home.app.logger.setLevel(logging.CRITICAL)
home.domain_registered = lambda domain: None

seen = []
def fake_ai(prompt, **kwargs):
    seen.append(prompt)
    return '{"spans": []}' if '"spans"' in prompt else '{"is_safe": true, "reason": "ok", "sender_name_matches": true}'
home.get_completion = fake_ai

results = []
def expect(name, ok, detail=""):
    results.append(bool(ok))
    print("PASS" if ok else "FAIL", name, "" if ok else detail)

for text, wanted in {
    "write to sam.reader@gmail.com": "write to [email at gmail.com]",
    "from maya@larkwell.example": "from maya@larkwell.example",
    "call +1 (412) 555-0199 now": "call [number] now",
    "call 412.555.0199": "call [number]",
    "card 4111 1111 1111 1111": "card [number]",
    "SSN 123-45-6789": "SSN [number]",
    "your code is 482913.": "your code is [number].",
    "due 2026-12-26 or 12-26-2026": "due 2026-12-26 or 12-26-2026",
    "pay $500000 or 1,250,000 dollars": "pay $500000 or 1,250,000 dollars",
    "meet at 10:30, room 204": "meet at 10:30, room 204",
    "server 192.168.100.200": "server 192.168.100.200",
    "http://192.168.100.200/login": "http://192.168.100.200/login",
    "http://x.example:abc/": "[link]",
    "secure-bank-12345678.com/login": "secure-bank-12345678.com/login",
    "https://paypa1.example/reset?token=abc123&user=sam": "https://paypa1.example/reset?token=…&user=…",
    "key a1b2c3d4e5f6a7b8c9d0e1f2": "key [code]",
    "Hi Sam, see you Monday.Thanks": "Hi Sam, see you Monday.Thanks",
}.items():
    got = home.redact_email(text, "maya@larkwell.example")
    expect(text, got.lower() == wanted.lower(), got)

with contextlib.redirect_stdout(io.StringIO()):
    out = home.app.test_client().post("/api/check/result/gmail", data=dict(
        title="Invoice for sam.reader@gmail.com 99887766", senderName="Maya", senderEmail="maya@larkwell.example",
        bodyText="Hi, sam.reader@gmail.com. Card 4111 1111 1111 1111, code 482913. " + "x" * 7920 + " last.one@school.example",
        altText="Account 55443322", replyTo="other.person@elsewhere.example",
        links=json.dumps([{"text": "sam.reader@gmail.com", "href": "https://evil.example/r?u=sam.reader"}]),
        attachments='["statement_12345678.zip"]')).get_json()
everything = "\n".join(seen)
secrets = ["sam.reader", "4111", "482913", "99887766", "55443322", "other.person", "12345678", "last.one"]
expect("no private details in any AI call", len(seen) >= 4 and not [s for s in secrets if s in everything],
       [s for s in secrets if s in everything])
expect("evidence is kept", all(s in everything for s in ("maya@larkwell.example", "evil.example", "elsewhere.example", ".zip")))
rows = {c["label"]: c for c in out["checks"]}
expect("the reader still sees the real details", "statement_12345678.zip" in rows["Attachments"]["text"]
       and "other.person@elsewhere.example" in rows["Reply-To"]["text"], rows)

start = time.time()
for nasty in ("a" * 20000, "a." * 10000, "1 " * 10000, "a-" * 10000, "a@" * 10000, "http://" * 2800):
    home.redact_email(nasty)
expect("stays fast on strange text", time.time() - start < 2, time.time() - start)

print(f"\n{sum(results)}/{len(results)} passed")
sys.exit(0 if all(results) else 1)
