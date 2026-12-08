# TrustVault

A secure document-sharing system where private files are reachable only by the
people they were explicitly shared with, access is enforced on the server, and
every security-relevant action is recorded in a tamper-evident audit trail.

Built for the **Snovasys Fresher Hiring Challenge 2026**.

- **Live app:** https://trustvault-4vww.onrender.com/
- **Repository:** [N-Sai-kiran-nsk/TrustVault](https://github.com/N-Sai-kiran-nsk/TrustVault)
- **Design notes:** [`THREATS.md`](THREATS.md) · **AI log:** [`PROMPTS.md`](PROMPTS.md)

---

## What it does

1. **Accounts** – registration, login, logout (Django auth, server-side sessions,
   hashed passwords).
2. **Upload** – an owner uploads a document. It is private to the owner by
   default.
3. **Share** – the owner grants a specific user **view** or **download** access.
4. **Access** – a user can open (`view`) or download a document only at the level
   granted and only while the grant exists. Every decision is made on the server.
   View-only recipients never receive the original file: PDF pages are
   rasterised server-side to watermarked PNGs, images are re-rendered with a
   watermark, and text is shown as escaped HTML. Download-capable users still
   receive the original.
5. **Revoke** – the owner removes a grant. Every previously working URL fails on
   the very next request.
6. **Audit** – upload, share, revoke, view, download, login (and denied attempts)
   each append exactly one entry recording actor, action, document and time.
7. **Audit viewer** – owners read the trail for their documents; administrators
   see everything. Entries are append-only and hash-chained.
8. **My documents / Shared with me** – the two listing pages.

## The guarantees, and where they live

| Guarantee | Implementation |
| --- | --- |
| **G1** No unauthorised access | `documents/permissions.py` is called by every document view. Unauthorised requests return **404** (no existence leak) *before* any file is fetched. Random/UUID guessing cannot bypass it. |
| **G2** Revoke is immediate | Permissions are read from the database on **every** request. There are no standalone share URLs or cached grants. Deleting the `DocumentShare` row is the revoke. Protected document responses are `no-store`/`no-cache`, and the UI forces a reload when a page is restored from the browser's back-forward cache. |
| **G3** Permission levels enforced | Separate `view_document` and `download_document` endpoints, each with its own server-side check. A view-only user gets 404 on download; PDFs are rasterised, images are re-rendered, and text is escaped into a preview page (`documents/preview.py`), so the original bytes are not sent to them. |
| **G4** Owner-only control | `can_manage()` gates share / revoke / delete. Naming someone else's document id is refused (404). Admins are also allowed (current policy: admins are trusted operators with full access). |
| **G5** Tamper-evident audit | `audit/models.py` + `audit/services.py` implement a SHA-256 hash chain. Model, queryset and Django-admin mutations are blocked; audit user FKs use `PROTECT` so deleting an account cannot rewrite hashed ids; `verify_chain()` detects edits. |

The tests that prove each guarantee are listed in [`THREATS.md`](THREATS.md).

---

## Tech stack

- **Python / Django 6** – application server, auth, ORM, sessions.
- **SQLite** locally; **PostgreSQL** in production (set `DATABASE_URL`).
- **Supabase Storage** – a **private** bucket. Files are uploaded and read only
  by the Django server using a service key; no public URLs are ever issued.
- **WhiteNoise + Gunicorn** – static files and WSGI serving.
- **Render** – hosting (free tier). Any platform with a persistent database and
  the same env vars works.

---

## Local setup

```bash
git clone https://github.com/N-Sai-kiran-nsk/TrustVault
cd TrustVault

python -m venv venv
# Windows: venv\Scripts\activate
# macOS/Linux: source venv/bin/activate

pip install -r requirements.txt

cp .env.example .env        # then edit .env with your values
python manage.py migrate
python manage.py createsuperuser
python manage.py runserver
```

Open <http://127.0.0.1:8000>.

The app needs Supabase credentials **only when you actually upload or open a
file**. The test suite mocks storage, so tests run offline.

### Environment variables

| Variable | Required | Purpose |
| --- | --- | --- |
| `DJANGO_SECRET_KEY` | yes (prod) | Signing key. Generated on Render. |
| `DJANGO_DEBUG` | yes | `True` locally, `False` in production. |
| `DJANGO_ALLOWED_HOSTS` | yes (prod) | Comma-separated hosts. |
| `DJANGO_CSRF_TRUSTED_ORIGINS` | yes (prod) | Comma-separated HTTPS origins. |
| `DATABASE_URL` | yes (prod) | PostgreSQL URL. Empty = local SQLite. |
| `SUPABASE_URL` | yes | Supabase project URL. |
| `SUPABASE_SECRET_KEY` | yes | Supabase service role key (server-only). |
| `SUPABASE_BUCKET_NAME` | yes | Private bucket name. |
| `LOGIN_THROTTLE_WINDOW` | no | Throttle window in seconds (default `300`). |
| `LOGIN_THROTTLE_MAX_ATTEMPTS` | no | Failed attempts per IP/username before `429` (default `10`). |

> The Supabase service key is powerful. It is read from the server environment,
> never shipped to the browser, and `.env` is git-ignored.

---

## Running the tests

```bash
python manage.py test
```

The security suite lives in `tests/`:

- `test_access_control.py` – G1, G3, G4 (IDOR, guessing UUIDs, permission levels,
  owner-only actions, method enforcement).
- `test_revocation.py` – G2 (same URLs fail immediately after revoke).
- `test_audit.py` – G5 (one entry per action, chain linkage, tamper detection,
  append-only enforcement, end-to-end lifecycle).
- `test_uploads_and_listing.py` – upload validation (size, type, UTF-8/NUL bytes, Pillow image verify), document search, and pagination.
- `test_pages.py` – page smoke checks, form accessibility attributes, and branded 403/404/500 pages.
- `test_email_auth.py` – email verification, login 2FA OTP, email/OTP reset, and trusted-contact peer recovery flows.
- `test_hardening.py` – admin read-only enforcement, CSRF enforcement,
  filename sanitisation, ambiguous usernames, invalid ids, view-only image/text
  preview leaks, login throttling, and safe `next` redirects.
- `test_security_regressions.py` – registration/verification behaviour,
  proxy-aware client IPs, scoped throttles, admin login protection, audit
  coverage for recovery and trusted contacts, enumeration neutrality, security
  headers, branded 405/429 pages, and accessible error/navigation markup.

Storage calls are mocked, so no network access is required. The suite has **126
tests** and runs offline.

---

## Deploying to Render (recommended)

1. **Database** – create a Supabase project (or any Postgres). Copy the
   **Session pooler** connection string (port `5432`, `sslmode=require`) into
   `DATABASE_URL`.
2. **Storage** – in Supabase Storage create a bucket named `trustvault-documents`
   and keep it **private**. Copy the project URL and the **service_role** key.
3. **Render** – create a **Web Service** from your GitHub repo:
   - Build command: `bash build.sh`
   - Start command: `gunicorn config.wsgi:application --bind 0.0.0.0:$PORT --workers 2 --timeout 60`
   - Health check path: `/healthz/`
   - Add the environment variables above. Set
     `DJANGO_ALLOWED_HOSTS=<your-app>.onrender.com` and
     `DJANGO_CSRF_TRUSTED_ORIGINS=https://<your-app>.onrender.com`.
4. Open the live URL **in a private window on another device** before submitting.

You can also use the included `render.yaml` blueprint.

> **Important:** not all free hosts provide persistent disk. SQLite on an
> ephemeral filesystem resets on redeploy, so always set `DATABASE_URL` to a real
> hosted Postgres in production.

---

## Project structure

```
TrustVault/
├── accounts/            # registration, login, logout, dashboard
├── documents/           # Document + DocumentShare models, permissions, views, storage
│   ├── permissions.py   # central server-side authorisation
│   ├── storage.py       # private Supabase wrapper
│   └── supabase_client.py
├── audit/               # AuditLog hash chain, services, owner/admin viewer
│   ├── models.py
│   ├── services.py      # record() + verify_chain()
│   └── views.py
├── config/              # settings, URLs, WSGI, health check
├── static/              # Obsidian/Cobalt theme CSS (vault.css) and UI JS (vault.js)
├── templates/           # base workspace shell, brand mark, and error templates
├── tests/               # security + functionality test suite
├── build.sh / render.yaml / Procfile
├── THREATS.md
├── PROMPTS.md
└── manage.py
```

---

## Security design in one paragraph

Authorisation is a single function (`effective_permission`) consulted on every
document request; the UI only reflects it. Files never leave the private bucket
except through `view_document` / `download_document`, which check the database
first. Download-capable users receive the original streamed `inline` or
`attachment` with `nosniff` and `Cache-Control: no-store`; view-only recipients
get server-rendered, watermarked previews (rasterised PDFs, re-rendered images,
escaped text). Revocation deletes the grant row, so it is effective immediately
with no token to expire. The audit log is append-only at the model, queryset and
admin layers and hash-chained, so any edit to history is detectable. Login
attempts are throttled per IP/username to slow online guessing.

## Known limitations / not finished

- Hash chaining makes tampering **detectable**, not impossible for someone with
  direct database access. See the honest discussion in `THREATS.md`.
- A view-only user can still screenshot or copy content they are shown — any
  content displayed on screen can be captured. Previewing prevents obtaining the
  original file, not capturing displayed pixels or text.
- Audit-chain writes are serialised with a process lock plus a PostgreSQL
  advisory lock; this is sufficient for the expected load but is not a
  distributed transaction manager.
- Login throttling uses Django's cache. Production uses a filesystem cache shared
  by all Gunicorn workers on the instance; point `CACHES` at Redis/Memcached for
  a multi-instance deployment.
- Browser hardening includes a Content-Security-Policy (Django nonce middleware),
  HSTS, `X-Frame-Options: DENY`, `nosniff`, a same-origin referrer policy, and a
  restrictive Permissions-Policy. Inline event handlers are not used.
- Admins are trusted operators: the confirmed product policy gives them full
  document access. If G1 must include admins later, switch to metadata/audit-only
  admin access.
- Files are limited to PDF/PNG/JPG/TXT up to 10 MB; content is type-checked but
  not antivirus-scanned.


## Email / OTP configuration

Email verification and login 2FA are **off by default** for safe local/demo deployment (`REQUIRE_EMAIL_VERIFICATION=False`, `REQUIRE_LOGIN_2FA=False`).

- **Local development (`smtp` or `console`):** Gmail SMTP (`EMAIL_HOST=smtp.gmail.com`, `EMAIL_PORT=587`) works locally or on paid hosts.
- **Render Free tier (`brevo` or `resend`):** Render Free web services block outbound SMTP ports (`25`, `465`, `587`). Set `BREVO_API_KEY` (works over HTTPS port `443` with a verified single sender address) or `RESEND_API_KEY` (with a verified domain) and `EMAIL_BACKEND=brevo` (or leave `EMAIL_BACKEND` unset so `BREVO_API_KEY`/`RESEND_API_KEY` auto-activates).

Relevant env vars:

- `REQUIRE_EMAIL_VERIFICATION` / `REQUIRE_LOGIN_2FA` - enable email verification / login OTP (default `False`)
- `EMAIL_BACKEND` - `brevo`, `resend`, `smtp`, `console`, `fallback`, or `locmem`
- `BREVO_API_KEY` / `RESEND_API_KEY` - HTTPS email API keys for port-443 delivery
- `EMAIL_HOST`, `EMAIL_PORT`, `EMAIL_HOST_USER`, `EMAIL_HOST_PASSWORD`, `EMAIL_USE_TLS`, `EMAIL_USE_SSL`
- `DEFAULT_FROM_EMAIL`, `EMAIL_TIMEOUT`
- `EMAIL_OTP_RESEND_SECONDS`, `EMAIL_OTP_MAX_ATTEMPTS`, `EMAIL_VERIFY_TTL_MINUTES`, `LOGIN_2FA_TTL_MINUTES`
- `CLIENT_IP_HEADER` (default `CF-Connecting-IP` on Render) and `CLIENT_IP_TRUST_X_FORWARDED_FOR` (default `False`) - select the proxy header used for throttle buckets and audit IPs. Only enable X-Forwarded-For if your proxy overwrites it.

Password reset supports email-link, email-code OTP, and trusted-contact peer recovery (approval required before password change).
