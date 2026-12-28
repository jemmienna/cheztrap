# Cheztrap

Cheztrap checks websites and emails for scams and phishing, then explains why they look safe or risky.

- **Chrome extension:** checks the page or Gmail email you have open. [Get it from the Chrome Web Store](https://chromewebstore.google.com/detail/cheztrap/nekhbkmakcoobbhgckdjakflhcdhpjjk).
- **Website:** paste a link at [cheztrap.com](https://cheztrap.com) to check it.

## How it works

1. When you click the extension, it reads the open page or email and sends it to the Flask server.
2. The server runs its own checks, such as links, attachments, sender verification (SPF, DKIM and DMARC) and domain age.
3. GPT-6 Luna judges the content. For websites, the address and page text are first stripped of personal details such as email addresses and long numbers.
4. The popup shows the verdict, the reason and a table of what was checked.

If a verdict has been corrected by hand in `verdict_overrides.json`, that correction is used.

## Run it locally

You need Python 3.11 and an [OpenAI API key](https://platform.openai.com/api-keys).

```bash
git clone https://github.com/jemmienna/cheztrap.git
cd cheztrap
python3.11 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Create a file named `.env` in the project folder:

```
OPENAI_API_KEY=your-key-here
```

Start the server:

```bash
flask --app home run --port 8000
```

Then open http://127.0.0.1:8000.

### Load the extension

1. Go to `chrome://extensions` and turn on **Developer mode**.
2. Click **Load unpacked** and choose the `chrome_extension` folder.

The extension uses the live server by default. To use your local one, change `hostname` at the top of `chrome_extension/popup.js` to `http://127.0.0.1:8000/`, then reload the extension. Change it back before publishing.

## Limits

The server enforces these. Set any of them in `.env` and restart to change them; days start at midnight UTC.

| Setting | Default | What it does |
| --- | --- | --- |
| `WEBSITE_CHECKS_PER_DAY` | 10 | Checks per person on the website |
| `EXTENSION_CHECKS_PER_DAY` | 30 | Checks per person in the extension (websites and emails together) |
| `SPENDING_CAP_PER_DAY` | 2 | Estimated dollars per day for everyone; after that, no AI calls |
| `SPENDING_CAP_PER_MONTH` | 20 | The same per month |
| `CACHE_HOURS` | 6 | How long a website result is reused. Reused results don't count. Emails are never saved |
| `AI_INPUT_PRICE`, `AI_OUTPUT_PRICE` | 0.25, 1.00 | Dollars per million tokens. Update these if you change the model |
| `USAGE_DB` | `usage.db` | Where the counts are kept |

People are told apart by a scrambled IP address, so a VPN or another network gets around the personal limit, and people on one network share it. The spending cap still applies to everyone.

## Project layout

| Path | What it is |
| --- | --- |
| `home.py` | The server: page routes, checks and AI prompts |
| `site_reader.py` | Opens a page typed on the website, safely, and reads what it shows |
| `limits.py` | Daily limits, the spending cap and the website cache |
| `chrome_extension/popup.js` | Reads the page or email and shows the result |
| `chrome_extension/rats.js` | The "Rats caught" counter, stored only in your browser |
| `templates/`, `static/` | The website |
| `verdict_overrides.json` | Verdicts corrected by hand |
| `tests/` | Email tests, including prompt injection |

## API

These endpoints take form data and return JSON. `GET /api/usage` returns how many checks you have left today.

| Endpoint | Checks | Main fields |
| --- | --- | --- |
| `POST /api/check/website` | A website | `url` (required), `pageTitle`, `pageDescription`, `pageText`, `pageForms` |
| `POST /api/scan/attachment` | One attachment, up to 10 MB | the file's bytes as the request body, and its name in the `X-File-Name` header |
| `POST /api/check/result/gmail` | An email | `title`, `bodyText`, `senderName`, `senderEmail`, `links`, `attachments`, `authResults`, `replyTo` |

`links`, `attachments` and `pageForms` are JSON lists sent as text. For example:

```bash
curl -d "url=https://example.com" http://127.0.0.1:8000/api/check/website
```

The response includes `is_safe`, `reason` and usually `checks`, the rows shown in the results table.

`verdict` is what people see: `safe`, `careful` or `unsafe`. `careful` means Cheztrap isn't sure, for example when an email looks fine but has a `.zip` file it can't look inside. `careful_reason` says why. `is_safe` is still the plain yes or no underneath.

## Correcting a verdict

Add the site or sender to `verdict_overrides.json`. Changes apply without a restart.

```json
{
  "sites": { "example.com": { "is_safe": true, "reason": "Checked by hand." } },
  "senders": { "scammer@gmail.com": { "is_safe": false } }
}
```

- A site also covers its subdomains.
- Free email domains such as `gmail.com` only work as full addresses.
- A sender marked safe only counts if the email passes sender verification.

## Tests

The tests below check fictional phishing and real-looking emails, with and without prompt injections. These call OpenAI, so **each run uses API credits**. No emails are sent.

```bash
python tests/baseline_test.py          # 16 emails, 3 times each
python tests/email_injection_test.py   # a second set of 16 emails
python tests/full_injection_test.py    # 32 injected emails, 3 times each
```

These are free, because the AI is faked:

```bash
python tests/limits_test.py            # daily limits, spending cap, cache
python tests/site_reader_test.py       # opening pages safely, redirects, hidden text
python tests/careful_test.py           # safe, careful and unsafe verdicts
python tests/ai_outage_test.py         # what happens when OpenAI is down
python tests/email_privacy_test.py     # personal details are removed
python tests/scan_test.py              # attachment scanning
```

Add `--show` to either of the first two to print the emails without calling OpenAI. The baseline and full injection tests save their results in `tests/results/`.

## Privacy

Cheztrap only reads a page or email when you ask it to, and it doesn't save them in a database. See the [privacy policy](https://cheztrap.com/privacy) for what is collected and which services receive it.

Cheztrap can make mistakes, so be careful even when something is marked safe.
