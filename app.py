#!/usr/bin/env python3
"""FormDrop - a form backend for static sites.

Zero dependencies: Python stdlib http.server + sqlite3 + smtplib.
Run: python3 app.py [port]   (default 8377)
Data: data.db next to this file.

Accounts: email + password (PBKDF2-HMAC-SHA256, stdlib hashlib).
Sessions: random token cookie, stored server-side.
Free tier: FORMDROP_FREE_LIMIT submissions per form per calendar month
(default 50). Submissions past the cap are rejected with HTTP 402.
Email forwarding: if SMTP_HOST is set in the environment, each submission
is emailed to the form's destination address via SMTP (SMTP_PORT,
SMTP_USER, SMTP_PASS, SMTP_FROM optional) and forward_status becomes
'sent' or 'failed: <error>'. With no SMTP configured, submissions stay
'queued' in the outbox. No mail is silently dropped.

Paid tier ($9/month, unlimited submissions): Stripe Checkout.
Set STRIPE_SECRET_KEY in the environment to enable payments; without
it the billing pages report "payments not configured" and nothing
breaks. Optional: STRIPE_PRICE_ID (a recurring price to charge;
without it the checkout session carries inline price data for
$9.00/month), STRIPE_WEBHOOK_SECRET (enables signature verification
on POST /stripe/webhook), FORMDROP_PUBLIC_URL (public base URL used
for checkout success/cancel URLs). Upgrades happen two ways, both
verified against the Stripe API before any plan change: the
/billing/success return path and the checkout.session.completed
webhook. Paid status is per account (the form's owner); paid owners'
forms skip the free cap.
"""
import hashlib
import hmac
import html
import json
import os
import secrets
import smtplib
import sqlite3
import sys
import threading
import urllib.error
import urllib.request
from datetime import datetime, timezone
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlparse

DB_PATH = __file__.rsplit("/", 1)[0] + "/data.db"
FREE_LIMIT = int(os.environ.get("FORMDROP_FREE_LIMIT", "50"))
STRIPE_SECRET_KEY = os.environ.get("STRIPE_SECRET_KEY", "")
STRIPE_WEBHOOK_SECRET = os.environ.get("STRIPE_WEBHOOK_SECRET", "")
STRIPE_PRICE_ID = os.environ.get("STRIPE_PRICE_ID", "")
PUBLIC_URL = os.environ.get("FORMDROP_PUBLIC_URL", "").rstrip("/")
PAID_PRICE_CENTS = 900


def payments_configured():
    return bool(STRIPE_SECRET_KEY)


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute(
        """CREATE TABLE IF NOT EXISTS forms(
            id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL,
            created_at TEXT NOT NULL, owner_email TEXT)"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS submissions(
            id INTEGER PRIMARY KEY AUTOINCREMENT, form_id TEXT NOT NULL,
            payload TEXT NOT NULL, received_at TEXT NOT NULL,
            forward_status TEXT NOT NULL DEFAULT 'queued')"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS users(
            email TEXT PRIMARY KEY, pw_hash TEXT NOT NULL,
            created_at TEXT NOT NULL)"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS sessions(
            token TEXT PRIMARY KEY, email TEXT NOT NULL,
            created_at TEXT NOT NULL)"""
    )
    # migrate older DBs that lack owner_email
    cols = [r[1] for r in conn.execute("PRAGMA table_info(forms)")]
    if "owner_email" not in cols:
        conn.execute("ALTER TABLE forms ADD COLUMN owner_email TEXT")
        conn.commit()
    # migrate older DBs that lack billing columns on users
    ucols = [r[1] for r in conn.execute("PRAGMA table_info(users)")]
    for col, ddl in (
        ("plan", "ALTER TABLE users ADD COLUMN plan TEXT NOT NULL DEFAULT 'free'"),
        ("stripe_customer_id", "ALTER TABLE users ADD COLUMN stripe_customer_id TEXT"),
        ("stripe_subscription_id",
         "ALTER TABLE users ADD COLUMN stripe_subscription_id TEXT"),
    ):
        if col not in ucols:
            conn.execute(ddl)
            conn.commit()
    return conn


def user_plan(email):
    """Return 'paid' or 'free' for an account email (None email -> free)."""
    if not email:
        return "free"
    conn = db()
    row = conn.execute("SELECT plan FROM users WHERE email=?",
                       (email,)).fetchone()
    conn.close()
    return row["plan"] if row and row["plan"] else "free"


def set_user_plan(email, plan, customer_id=None, subscription_id=None):
    conn = db()
    conn.execute("UPDATE users SET plan=? WHERE email=?", (plan, email))
    if customer_id:
        conn.execute("UPDATE users SET stripe_customer_id=? WHERE email=?",
                     (customer_id, email))
    if subscription_id:
        conn.execute(
            "UPDATE users SET stripe_subscription_id=? WHERE email=?",
            (subscription_id, email))
    conn.commit()
    conn.close()


def stripe_api(method, path, params=None):
    """One Stripe API call. Returns parsed JSON dict or None on failure."""
    if not STRIPE_SECRET_KEY:
        return None
    data = urlencode(params, doseq=True).encode() if params else None
    req = urllib.request.Request(
        f"https://api.stripe.com{path}", data=data, method=method)
    req.add_header("Authorization", f"Bearer {STRIPE_SECRET_KEY}")
    if data:
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return json.loads(resp.read().decode())
    except Exception:
        return None


def create_checkout_session(user_email, base):
    """Create a Stripe Checkout session for the $9/month tier."""
    params = {
        "mode": "subscription",
        "success_url": f"{base}/billing/success?session_id={{CHECKOUT_SESSION_ID}}",
        "cancel_url": f"{base}/billing",
        "client_reference_id": user_email,
        "metadata[user_email]": user_email,
    }
    if STRIPE_PRICE_ID:
        params["line_items[0][price]"] = STRIPE_PRICE_ID
        params["line_items[0][quantity]"] = "1"
    else:
        params["line_items[0][quantity]"] = "1"
        params["line_items[0][price_data][currency]"] = "usd"
        params["line_items[0][price_data][unit_amount]"] = str(PAID_PRICE_CENTS)
        params["line_items[0][price_data][recurring][interval]"] = "month"
        params["line_items[0][price_data][product_data][name]"] = \
            "FormDrop Paid - unlimited submissions"
    return stripe_api("POST", "/v1/checkout/sessions", params)


def verify_checkout_session(session_id):
    """Fetch a checkout session from Stripe and return it if it is a
    paid FormDrop subscription session, else None."""
    if not session_id:
        return None
    sess = stripe_api("GET", f"/v1/checkout/sessions/{session_id}")
    if not sess:
        return None
    if sess.get("mode") != "subscription":
        return None
    if sess.get("payment_status") not in ("paid", "no_payment_required"):
        return None
    return sess


def apply_paid_session(sess):
    """Upgrade the account a verified paid session belongs to."""
    email = (sess.get("metadata") or {}).get("user_email") or \
        sess.get("client_reference_id")
    if not email:
        return False
    set_user_plan(email, "paid", customer_id=sess.get("customer"),
                  subscription_id=sess.get("subscription"))
    return True


def verify_webhook_signature(raw_body, sig_header):
    """Verify a Stripe-Signature header against STRIPE_WEBHOOK_SECRET."""
    if not STRIPE_WEBHOOK_SECRET:
        return True  # no secret configured: caller re-verifies via API
    try:
        parts = dict(p.split("=", 1) for p in sig_header.split(","))
        timestamp = parts["t"]
        signed = f"{timestamp}.".encode() + raw_body
        expected = hmac.new(STRIPE_WEBHOOK_SECRET.encode(), signed,
                            hashlib.sha256).hexdigest()
        return any(secrets.compare_digest(expected, v)
                   for k, v in (p.split("=", 1) for p in sig_header.split(","))
                   if k == "v1")
    except Exception:
        return False


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def month_prefix():
    return datetime.now(timezone.utc).strftime("%Y-%m")


def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), bytes.fromhex(salt), 200_000).hex()
    return f"{salt}${digest}"


def check_password(password, stored):
    try:
        salt, _ = stored.split("$", 1)
    except ValueError:
        return False
    return secrets.compare_digest(hash_password(password, salt), stored)


def forward_email(form, payload, sub_id):
    """Send one submission by SMTP if configured. Updates forward_status."""
    host = os.environ.get("SMTP_HOST")
    if not host:
        return  # stays 'queued' - honest outbox state
    msg = EmailMessage()
    msg["Subject"] = f"[FormDrop] New submission: {form['name']}"
    msg["From"] = os.environ.get("SMTP_FROM", "formdrop@localhost")
    msg["To"] = form["email"]
    lines = [f"Form: {form['name']}", f"Submission: #{sub_id}", ""]
    lines += [f"{k}: {v}" for k, v in payload.items()]
    msg.set_content("\n".join(lines))
    status = "sent"
    try:
        port = int(os.environ.get("SMTP_PORT", "587"))
        with smtplib.SMTP(host, port, timeout=15) as server:
            if port == 587:
                server.starttls()
            user = os.environ.get("SMTP_USER")
            if user:
                server.login(user, os.environ.get("SMTP_PASS", ""))
            server.send_message(msg)
    except Exception as exc:  # recorded, never hidden
        status = f"failed: {type(exc).__name__}"
    conn = db()
    conn.execute("UPDATE submissions SET forward_status=? WHERE id=?",
                 (status, sub_id))
    conn.commit()
    conn.close()


PAGE = """<!doctype html><html><head><meta charset="utf-8">
<title>{title} - FormDrop</title>
<style>
body{{font-family:system-ui,sans-serif;max-width:760px;margin:40px auto;padding:0 16px;color:#1a1a1a}}
a{{color:#0b5fff}} code,pre{{background:#f2f2f2;padding:2px 6px;border-radius:4px}}
pre{{padding:12px;overflow-x:auto}} table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top}}
input{{padding:8px;width:100%;box-sizing:border-box;margin:4px 0 12px}}
button{{padding:10px 18px;background:#0b5fff;color:#fff;border:0;border-radius:6px;cursor:pointer}}
.card{{border:1px solid #ddd;border-radius:8px;padding:16px;margin:16px 0}}
</style></head><body>{body}</body></html>"""


def landing(user_email):
    if user_email:
        account = (f'<p>Signed in as {html.escape(user_email)} - '
                   f'<a href="/dashboard">dashboard</a> - '
                   f'<a href="/logout">log out</a></p>')
    else:
        account = ('<p><a href="/login">Log in</a> or '
                   '<a href="/signup">create an account</a> to own your '
                   'forms and see your inbox.</p>')
    body = f"""
<h1>FormDrop</h1>
<p><strong>Forms for static sites. No backend to run.</strong></p>
<p>Create a form, paste one HTML snippet into any static page, and every
submission lands in your inbox dashboard and is forwarded to your email.</p>
{account}
<div class="card"><h2>Create your first form</h2>
<form method="post" action="/forms">
<label>Form name<input name="name" required placeholder="Contact form"></label>
<label>Destination email<input name="email" type="email" required placeholder="you@example.com"></label>
<button type="submit">Create form</button></form></div>
<div class="card"><h2>Pricing</h2>
<p><strong>Free</strong> - {FREE_LIMIT} submissions / month per form</p>
<p><strong>Paid - $9 / month</strong> - unlimited submissions</p>
<p><a href="/billing">Billing and upgrade</a></p>
</div>"""
    return PAGE.format(title="Forms for static sites", body=body)


def embed_snippet(base, form_id):
    return (
        f'<form action="{base}/f/{form_id}" method="POST">\n'
        '  <input type="text" name="name" placeholder="Your name" required>\n'
        '  <input type="email" name="email" placeholder="Your email" required>\n'
        '  <textarea name="message" placeholder="Your message"></textarea>\n'
        '  <button type="submit">Send</button>\n'
        "</form>"
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    @property
    def base(self):
        if PUBLIC_URL:
            return PUBLIC_URL
        return f"http://{self.headers.get('Host', 'localhost')}"

    def current_user(self):
        cookie = self.headers.get("Cookie", "")
        for part in cookie.split(";"):
            part = part.strip()
            if part.startswith("fd_session="):
                token = part.split("=", 1)[1]
                conn = db()
                row = conn.execute(
                    "SELECT email FROM sessions WHERE token=?",
                    (token,)).fetchone()
                conn.close()
                return row["email"] if row else None
        return None

    def send_html(self, body, status=200):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, obj, status=200):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def redirect(self, location, cookie=None):
        self.send_response(303)
        self.send_header("Location", location)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()

    def read_fields(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        ctype = self.headers.get("Content-Type", "")
        if "application/json" in ctype:
            try:
                data = json.loads(raw or b"{}")
                return {k: str(v) for k, v in data.items()}
            except json.JSONDecodeError:
                return {}
        parsed = parse_qs(raw.decode("utf-8", "replace"))
        return {k: v[0] for k, v in parsed.items()}

    # ---------- GET ----------
    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/":
            return self.send_html(landing(self.current_user()))
        if path == "/dashboard":
            return self.dashboard()
        if path.startswith("/forms/"):
            return self.form_detail(path.split("/")[2])
        if path == "/thanks":
            return self.send_html(PAGE.format(
                title="Thanks",
                body="<h1>Thanks.</h1><p>Your submission was received.</p>"))
        if path == "/login":
            return self.send_html(PAGE.format(title="Log in", body="""
<h1>Log in</h1>
<form method="post" action="/login">
<label>Email<input name="email" type="email" required></label>
<label>Password<input name="password" type="password" required></label>
<button type="submit">Log in</button></form>
<p>No account? <a href="/signup">Sign up</a></p>"""))
        if path == "/signup":
            return self.send_html(PAGE.format(title="Sign up", body="""
<h1>Create an account</h1>
<form method="post" action="/signup">
<label>Email<input name="email" type="email" required></label>
<label>Password<input name="password" type="password" required minlength="8"></label>
<button type="submit">Sign up</button></form>
<p>Forms whose destination email matches your account email are
claimed to your account automatically.</p>"""))
        if path == "/billing":
            return self.billing_page()
        if path == "/billing/success":
            return self.billing_success()
        if path == "/logout":
            cookie = self.headers.get("Cookie", "")
            for part in cookie.split(";"):
                part = part.strip()
                if part.startswith("fd_session="):
                    conn = db()
                    conn.execute("DELETE FROM sessions WHERE token=?",
                                 (part.split("=", 1)[1],))
                    conn.commit()
                    conn.close()
            return self.redirect(
                "/", "fd_session=; Path=/; Max-Age=0")
        return self.send_html(PAGE.format(title="404", body="<h1>Not found</h1>"), 404)

    def billing_page(self, note=""):
        user = self.current_user()
        if not user:
            return self.redirect("/login")
        plan = user_plan(user)
        if plan == "paid":
            status = ("<p><strong>Paid plan active.</strong> Your forms "
                      "accept unlimited submissions.</p>")
            action = ""
        elif payments_configured():
            status = (f"<p>Current plan: <strong>Free</strong> - "
                      f"{FREE_LIMIT} submissions / month per form.</p>")
            action = ("""<form method="post" action="/billing/checkout">
<button type="submit">Upgrade to Paid - $9 / month</button></form>
<p>Checkout is hosted by Stripe. Paid applies to your account as
soon as payment is confirmed.</p>""")
        else:
            status = (f"<p>Current plan: <strong>Free</strong> - "
                      f"{FREE_LIMIT} submissions / month per form.</p>"
                      "<p><strong>Payments are not configured yet.</strong> "
                      "The $9/month Paid tier cannot be purchased until "
                      "checkout opens. The free tier is fully working.</p>")
            action = ""
        body = f"""<h1>Billing</h1>
<p>Signed in as {html.escape(user)} - <a href="/dashboard">dashboard</a> -
<a href="/logout">log out</a></p>
{note}
<div class="card"><h2>Your plan</h2>{status}{action}</div>"""
        self.send_html(PAGE.format(title="Billing", body=body))

    def billing_success(self):
        user = self.current_user()
        if not user:
            return self.redirect("/login")
        query = parse_qs(urlparse(self.path).query)
        session_id = (query.get("session_id") or [""])[0]
        sess = verify_checkout_session(session_id)
        if sess and apply_paid_session(sess):
            return self.billing_page(
                note="<p><strong>Payment confirmed. Your account is now "
                     "on the Paid plan.</strong></p>")
        return self.billing_page(
            note="<p>We could not confirm that payment yet. If you just "
                 "paid, give it a moment and reload this page; if the "
                 "charge completed, your plan updates automatically.</p>")

    def dashboard(self):
        user = self.current_user()
        if not user:
            return self.redirect("/login")
        conn = db()
        forms = conn.execute(
            "SELECT * FROM forms WHERE owner_email=? ORDER BY created_at DESC",
            (user,)).fetchall()
        rows = ""
        for f in forms:
            count = conn.execute(
                "SELECT COUNT(*) c FROM submissions WHERE form_id=?", (f["id"],)
            ).fetchone()["c"]
            rows += (f'<tr><td><a href="/forms/{f["id"]}">{html.escape(f["name"])}</a></td>'
                     f'<td>{html.escape(f["email"])}</td><td>{count}</td>'
                     f'<td><code>{self.base}/f/{f["id"]}</code></td></tr>')
        subs = conn.execute(
            """SELECT s.*, f.name AS form_name FROM submissions s
               JOIN forms f ON f.id = s.form_id
               WHERE f.owner_email=? ORDER BY s.id DESC LIMIT 50""",
            (user,)).fetchall()
        conn.close()
        sub_rows = ""
        for s in subs:
            payload = json.loads(s["payload"])
            pretty = "<br>".join(
                f"<strong>{html.escape(k)}</strong>: {html.escape(v)}"
                for k, v in payload.items())
            sub_rows += (f'<tr><td>{s["id"]}</td><td>{html.escape(s["form_name"])}</td>'
                         f"<td>{pretty}</td><td>{s['received_at']}</td>"
                         f"<td>{s['forward_status']}</td></tr>")
        plan = user_plan(user)
        plan_note = ("Paid plan: unlimited submissions. "
                     if plan == "paid" else
                     f"Free plan: {FREE_LIMIT} submissions / month per form. ")
        body = f"""<h1>Dashboard</h1>
<p>Signed in as {html.escape(user)} - <a href="/logout">log out</a></p>
<p>{plan_note}<a href="/billing">Billing</a></p>
<h2>Your forms</h2><table><tr><th>Name</th><th>Destination email</th>
<th>Submissions</th><th>Endpoint</th></tr>{rows or '<tr><td colspan="4">No forms yet</td></tr>'}</table>
<h2>Latest submissions</h2><table><tr><th>#</th><th>Form</th><th>Data</th>
<th>Received (UTC)</th><th>Email forward</th></tr>{sub_rows or '<tr><td colspan="5">No submissions yet</td></tr>'}</table>
<p><a href="/">Create another form</a></p>"""
        self.send_html(PAGE.format(title="Dashboard", body=body))

    def form_detail(self, form_id):
        conn = db()
        f = conn.execute("SELECT * FROM forms WHERE id=?", (form_id,)).fetchone()
        if not f:
            conn.close()
            return self.send_html(PAGE.format(title="404", body="<h1>Form not found</h1>"), 404)
        user = self.current_user()
        if f["owner_email"] and f["owner_email"] != user:
            conn.close()
            return self.redirect("/login")
        subs = conn.execute(
            "SELECT * FROM submissions WHERE form_id=? ORDER BY id DESC", (form_id,)
        ).fetchall()
        used = conn.execute(
            "SELECT COUNT(*) c FROM submissions WHERE form_id=? AND received_at LIKE ?",
            (form_id, month_prefix() + "%")).fetchone()["c"]
        conn.close()
        sub_rows = ""
        for s in subs:
            payload = json.loads(s["payload"])
            pretty = "<br>".join(
                f"<strong>{html.escape(k)}</strong>: {html.escape(v)}"
                for k, v in payload.items())
            sub_rows += (f'<tr><td>{s["id"]}</td><td>{pretty}</td>'
                         f"<td>{s['received_at']}</td><td>{s['forward_status']}</td></tr>")
        snippet = html.escape(embed_snippet(self.base, form_id))
        if user_plan(f["owner_email"]) == "paid":
            usage_line = ("<p>Paid plan: unlimited submissions "
                          f"({used} received this month).</p>")
        else:
            usage_line = (f"<p>Free tier this month: {used} of "
                          f"{FREE_LIMIT} submissions used.</p>")
        body = f"""<h1>{html.escape(f['name'])}</h1>
<p>Destination email: {html.escape(f['email'])}</p>
{usage_line}
<div class="card"><h2>Your endpoint</h2>
<p><code>{self.base}/f/{form_id}</code></p>
<h2>Embed snippet</h2><pre>{snippet}</pre>
<p>Paste it into any static page. Submissions POST to the endpoint,
land in this inbox, and are forwarded to {html.escape(f['email'])}.</p></div>
<h2>Submissions</h2><table><tr><th>#</th><th>Data</th><th>Received (UTC)</th>
<th>Email forward</th></tr>{sub_rows or '<tr><td colspan="4">No submissions yet</td></tr>'}</table>
<p><a href="/dashboard">Dashboard</a></p>"""
        self.send_html(PAGE.format(title=f["name"], body=body))

    # ---------- POST ----------
    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/stripe/webhook":
            return self.stripe_webhook()
        if path == "/billing/checkout":
            user = self.current_user()
            if not user:
                return self.redirect("/login")
            if not payments_configured():
                return self.send_html(PAGE.format(
                    title="Payments not configured",
                    body="<h1>Payments are not configured yet.</h1>"
                         "<p>The Paid tier cannot be purchased until "
                         "checkout opens. <a href='/billing'>Back to "
                         "billing</a>.</p>"), 503)
            if user_plan(user) == "paid":
                return self.redirect("/billing")
            sess = create_checkout_session(user, self.base)
            if not sess or not sess.get("url"):
                return self.send_html(PAGE.format(
                    title="Checkout unavailable",
                    body="<h1>Checkout could not be opened.</h1>"
                         "<p>Stripe did not return a checkout session. "
                         "Nothing was charged. <a href='/billing'>Back "
                         "to billing</a>.</p>"), 502)
            return self.redirect(sess["url"])
        if path == "/signup":
            fields = self.read_fields()
            email = (fields.get("email") or "").strip().lower()
            password = fields.get("password") or ""
            if "@" not in email or len(password) < 8:
                return self.send_html(PAGE.format(
                    title="Error",
                    body="<h1>A valid email and a password of 8+ characters are required.</h1>"), 400)
            conn = db()
            if conn.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
                conn.close()
                return self.send_html(PAGE.format(
                    title="Error",
                    body="<h1>That email already has an account. <a href='/login'>Log in</a>.</h1>"), 400)
            conn.execute(
                "INSERT INTO users(email, pw_hash, created_at) VALUES (?,?,?)",
                (email, hash_password(password), now()))
            # claim unowned forms whose destination email matches
            conn.execute(
                "UPDATE forms SET owner_email=? WHERE owner_email IS NULL AND email=?",
                (email, email))
            conn.commit()
            conn.close()
            return self.start_session(email)
        if path == "/login":
            fields = self.read_fields()
            email = (fields.get("email") or "").strip().lower()
            password = fields.get("password") or ""
            conn = db()
            row = conn.execute("SELECT * FROM users WHERE email=?",
                               (email,)).fetchone()
            conn.close()
            if not row or not check_password(password, row["pw_hash"]):
                return self.send_html(PAGE.format(
                    title="Error",
                    body="<h1>Email or password did not match.</h1>"), 401)
            return self.start_session(email)
        if path == "/forms":
            fields = self.read_fields()
            name = (fields.get("name") or "").strip()
            email = (fields.get("email") or "").strip()
            if not name or "@" not in email:
                return self.send_html(PAGE.format(
                    title="Error",
                    body="<h1>Name and a valid destination email are required.</h1>"), 400)
            form_id = secrets.token_urlsafe(9)
            owner = self.current_user()
            conn = db()
            conn.execute("INSERT INTO forms VALUES (?,?,?,?,?)",
                         (form_id, name, email, now(), owner))
            conn.commit()
            conn.close()
            return self.redirect(f"/forms/{form_id}")
        if path.startswith("/f/"):
            form_id = path.split("/")[2]
            conn = db()
            f = conn.execute("SELECT * FROM forms WHERE id=?", (form_id,)).fetchone()
            if not f:
                conn.close()
                return self.send_json({"error": "form not found"}, 404)
            used = conn.execute(
                "SELECT COUNT(*) c FROM submissions WHERE form_id=? AND received_at LIKE ?",
                (form_id, month_prefix() + "%")).fetchone()["c"]
            if used >= FREE_LIMIT and user_plan(f["owner_email"]) != "paid":
                conn.close()
                return self.send_json(
                    {"error": "free tier limit reached for this form",
                     "limit": FREE_LIMIT}, 402)
            fields = self.read_fields()
            redirect = fields.pop("_redirect", "")
            cur = conn.execute(
                "INSERT INTO submissions(form_id, payload, received_at) VALUES (?,?,?)",
                (form_id, json.dumps(fields), now()))
            conn.commit()
            sub_id = cur.lastrowid
            form_row = dict(f)
            conn.close()
            threading.Thread(target=forward_email,
                             args=(form_row, fields, sub_id),
                             daemon=True).start()
            if "application/json" in (self.headers.get("Accept") or "") or \
               "application/json" in (self.headers.get("Content-Type") or ""):
                return self.send_json({"ok": True, "submission_id": sub_id})
            return self.redirect(redirect or "/thanks")
        return self.send_json({"error": "not found"}, 404)

    def stripe_webhook(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        if not verify_webhook_signature(
                raw, self.headers.get("Stripe-Signature", "")):
            return self.send_json({"error": "bad signature"}, 400)
        try:
            event = json.loads(raw or b"{}")
        except json.JSONDecodeError:
            return self.send_json({"error": "bad payload"}, 400)
        etype = event.get("type", "")
        obj = (event.get("data") or {}).get("object") or {}
        if etype == "checkout.session.completed":
            # Never trust the payload alone: re-verify with Stripe.
            sess = verify_checkout_session(obj.get("id"))
            if sess:
                apply_paid_session(sess)
        elif etype == "customer.subscription.deleted":
            email = None
            conn = db()
            row = conn.execute(
                "SELECT email FROM users WHERE stripe_subscription_id=?",
                (obj.get("id"),)).fetchone()
            if row:
                email = row["email"]
            conn.close()
            if email:
                set_user_plan(email, "free")
        return self.send_json({"received": True})

    def start_session(self, email):
        token = secrets.token_urlsafe(32)
        conn = db()
        conn.execute("INSERT INTO sessions VALUES (?,?,?)",
                     (token, email, now()))
        conn.commit()
        conn.close()
        return self.redirect(
            "/dashboard",
            f"fd_session={token}; Path=/; HttpOnly; SameSite=Lax")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else int(os.environ.get("PORT", "8377"))
    bind = os.environ.get("FORMDROP_BIND", "127.0.0.1")
    db().close()
    print(f"FormDrop running at http://{bind}:{port}")
    ThreadingHTTPServer((bind, port), Handler).serve_forever()
