# TrustVault

A secure document-sharing system where private files are reachable only by the
people they were explicitly shared with, access is enforced on the server, and
every security-relevant action is recorded in a tamper-evident audit trail.

Built for the **Snovasys Fresher Hiring Challenge 2026**.

- **Live app:** https://trustvault-4vww.onrender.com/
- **Repository:** [N-Sai-kiran-nsk/TrustVault](https://github.com/N-Sai-kiran-nsk/TrustVault) _(keep private until the deadline)_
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
   View-only recipients of a PDF never receive the original file: pages are
   rasterised server-side to watermarked PNGs, so the browser's PDF viewer does
   not expose a download/save action for the original document.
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
| **G2** Revoke is immediate | Permissions are read from the database on **every** request. There are no standalone share URLs or cached grants. Deleting the `DocumentShare` row is the revoke. |
| **G3** Permission levels enforced | Separate `view_document` and `download_document` endpoints, each with its own server-side check. A view-only user gets 404 on download; view-only PDFs are rasterised to watermarked PNGs (`documents/preview.py`), so the raw PDF is never sent to them. |
| **G4** Owner-only control | `can_manage()` gates share / revoke / delete. Naming someone else's document id is refused (404). Admins are also allowed. |
| **G5** Tamper-evident audit | `audit/models.py` + `audit/services.py` implement a SHA-256 hash chain. ORM updates/deletes are blocked; the admin is read-only; `verify_chain()` detects edits. |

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
git clone <your-private-repo-url>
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
- `test_uploads_and_listing.py` – upload validation and listing pages.

Storage calls are mocked, so no network access is required.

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
├── templates/           # base layout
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
of a PDF instead get a server-rendered, watermarked page image. Revocation
deletes the grant row, so it is effective immediately with no token to expire.
The audit log is append-only at the model and admin layers and hash-chained, so
any edit to history is detectable.

## Known limitations / not finished

- Hash chaining makes tampering **detectable**, not impossible for someone with
  direct database access. See the honest discussion in `THREATS.md`.
- A view-only user can still screenshot or save the rendered page image they are
  shown — any content displayed on screen can be captured. Rasterising prevents
  downloading the original PDF, not capturing displayed pixels.
- Audit-chain writes are serialised with a process lock plus a PostgreSQL
  advisory lock; this is sufficient for the expected load but is not a
  distributed transaction manager.
- No email verification, password reset, or rate limiting yet. Login failures
  are audited instead.
- Files are limited to PDF/PNG/JPG/TXT up to 10 MB.
