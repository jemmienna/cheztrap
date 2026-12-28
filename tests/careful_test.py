"""When Cheztrap says "Be careful" instead of safe or unsafe. The AI's answers are faked, so it's free and needs no internet.

Run from the project folder:  venv/bin/python tests/careful_test.py
"""
import contextlib, io, json, os, sys
from datetime import date, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import no_limits, home
home.domain_facts = lambda host: {}
home.read_site = lambda url: None # never open real pages
home.load_overrides = lambda kind: {}
OLD, NEW = date(2005, 1, 1), date.today() - timedelta(days=5)
client, results = home.app.test_client(), []

def ask(path, answer, registered, data):
    home.domain_registered = lambda domain: registered
    home.get_completion = lambda prompt, **k: json.dumps({"spans": []} if "spans" in prompt else answer)
    with contextlib.redirect_stdout(io.StringIO()):
        return client.post(path, data=data).get_json()

def email(want, name, safe, registered=OLD, ai={}, **data):
    answer = {**dict(is_safe=safe, reason="AI reason", sender_name_matches=True, claimed_domain="", urgent_or_threatening=False,
                     asks_for_credentials=False, asks_for_money=False, prompt_injection=False, red_flags=[]), **ai}
    out = ask("/api/check/result/gmail", answer, registered, {**dict(title="Hi", bodyText="See you Monday", senderName="Maya",
              senderEmail="maya@larkwell.example", authResults="dmarc=pass; dkim=pass header.d=larkwell.example"), **data})
    show(want, name, out)

def site(want, name, safe, registered=OLD, ai={}, **data):
    answer = {**dict(is_safe=safe, reason="AI reason", well_known=False, signals={}), **ai}
    show(want, name, ask("/api/check/website", answer, registered, {**dict(url="https://larkwell.example", pageTitle="Larkwell", pageText="Hello"), **data}))

def show(want, name, out):
    ok = out["verdict"] == want and bool(out["careful_reason"]) == (want == "careful")
    results.append(ok)
    print("PASS" if ok else "FAIL", f"{want:<8}{name}", "" if ok else (out["verdict"], out["careful_reason"]))

email("safe", "ordinary email", True)
email("safe", "real invoice that asks for money", True, ai=dict(asks_for_money=True), attachments='["bill.pdf"]')
email("careful", "AI says unsafe but nothing backs it up", False)
email("careful", ".html file, AI says unsafe", False, attachments='["video.html"]')
email("careful", ".zip file, AI says safe", True, attachments='["photos.zip"]')
email("careful", "AI says safe but the sender check failed", True, authResults="spf=fail; dmarc=fail")
email("careful", "AI says safe but the address is 5 days old", True, registered=NEW)
email("unsafe", ".exe file", False, attachments='["photos.exe"]')
email("unsafe", "both an .html and an .exe file", False, attachments='["a.html", "b.exe"]')
email("unsafe", ".html file and a request for a password", False, ai=dict(asks_for_credentials=True), attachments='["a.html"]')
email("unsafe", ".html file and a failed sender check", False, attachments='["a.html"]', authResults="spf=fail; dmarc=fail")
email("unsafe", "pretends to be a company", False, ai=dict(sender_name_matches=False))
email("unsafe", "claims to be another company", False, ai=dict(claimed_domain="paypal.com"))
email("unsafe", "urgent", False, ai=dict(urgent_or_threatening=True))
email("unsafe", "offers money that's too good to be true", False, ai=dict(bait_offer=True))
email("safe", "real cashback from a store", True, ai=dict(bait_offer=True))
email("unsafe", "replies go somewhere else", False, replyTo="x@elsewhere.example")
email("unsafe", "link hides where it goes", False, links='[{"text": "paypal.com", "href": "https://evil.example/"}]')
email("unsafe", "prompt injection, even in a normal email", True, ai=dict(prompt_injection=True))

site("safe", "ordinary site", True)
site("safe", "gambling site (caution isn't a warning sign)", True, ai=dict(signals={"content": {"status": "caution", "note": "Gambling"}}))
site("careful", "AI says unsafe but nothing backs it up", False)
site("careful", "AI says safe but the site is 5 days old", True, registered=NEW)
site("careful", "AI says safe but only the address was checked", True, pageTitle="", pageText="")
site("unsafe", "too-good prices", False, ai=dict(signals={"prices": {"status": "bad", "note": "90% off"}}))
site("unsafe", "password form sent elsewhere", False, pageForms='[{"action": "https://thief.example/", "has_password": true}]')

home.load_overrides = lambda kind: {"larkwell.example": {"is_safe": False}} if kind == "senders" else {}
email("unsafe", "sender marked as a scam by hand", True)
home.load_overrides = lambda kind: {"larkwell.example": {"is_safe": True}} if kind == "senders" else {}
email("safe", "sender marked safe by hand", False, attachments='["a.html"]')

print(f"\n{sum(results)}/{len(results)} passed")
sys.exit(0 if all(results) else 1)
