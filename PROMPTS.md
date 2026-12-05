# PROMPTS.md — AI-assisted development log

I built TrustVault with an AI coding assistant. This log records, as honestly as
I can, what I asked for, what the assistant produced, where it was wrong, and
what I did instead. AI is allowed and expected for this challenge; the point is
to show where it needed correcting.

> **Note on commit links:** each entry links to the commit that contains the
> fix. The work was done in staged commits on purpose so the history is
> readable; link targets are full commit URLs on this repository.

---

## 2026-12-04 — Scaffold, auth, first upload

**Asked:** Set up a Django project with `accounts`, `documents`, `audit` apps,
registration/login/logout, a dashboard, and PDF upload to a private Supabase
bucket.

**Produced:** Project layout, `accounts` auth views/forms, a `Document` model, a
PDF-only upload form, and a Supabase upload helper. Committed as the initial
scaffold (`c3d531e`).

**What was wrong:** the generated `config/settings.py` contained:

```python
SECRET_KEY = os.getenv('c9q2c3^lg=ker^*%60@v@c$rxdgrdg=...')
```

It passed the *secret value* as the environment-variable **name**, so
`SECRET_KEY` would resolve to `None`. It also hard-coded `DEBUG = True` and left
`ALLOWED_HOSTS = []`, with no `requirements.txt`. This is exactly the kind of
confident-looking mistake that would have failed immediately on deploy.

**What I did:** rewrote settings to read `DJANGO_SECRET_KEY`, drive `DEBUG` and
`ALLOWED_HOSTS` from the environment, and fail closed if the secret is missing
while `DEBUG=False`. Added `requirements.txt`.
**Commit:** [`eac0528`](https://github.com/N-Sai-kiran-nsk/TrustVault/commit/eac0528) — *fix(settings): read SECRET_KEY from env, env-config*

---

## 2026-12-05 — Sharing and audit data model

**Asked:** Model the core of the challenge: per-document, per-user grants at
`view`/`download` level, plus an audit log with actor, action, document and time.

**Produced:** `DocumentShare` (unique per document+user, with `shared_by`) and an
`AuditLog` with snapshot fields (`actor_username`, `document_title`,
`target_username`) and `prev_hash`/`entry_hash`.

**What was wrong / what I changed:** the first version used a hard delete for
documents. That conflicts with an audit row that must reference the document
forever — and a `PROTECT` foreign key would make deleting a document raise. I
moved to a **soft delete** (`is_deleted`, `deleted_at`) so the audit truth
survives, and added a `document_uuid` snapshot because the FK can be null after
account deletion. I checked this decision against G5 ("no gaps").
**Commit:** [`daebad5`](https://github.com/N-Sai-kiran-nsk/TrustVault/commit/daebad5) — *feat(models): DocumentShare, soft delete, AuditLog*

---

## 2026-12-05 — Server-side authorisation (the part that matters)

**Asked:** Enforce G1–G4 on the server: strangers get nothing, view cannot
download, only owners/admins can share/revoke/delete, revocation is immediate.

**Produced:** a single `documents/permissions.py` with `effective_permission`,
`can_view`, `can_download`, `can_manage`, and views that call it before touching
storage.

**What was wrong:** in the first draft of the file-streaming helper I wrote:

```python
response['Content-Disposition'] = content_disposition_header(
    disposition, document.original_filename   # 'inline' / 'attachment'
)
```

Django's `content_disposition_header` takes a **boolean** `as_attachment` as its
first argument, not the string. Passing `'inline'` (truthy) would have made
every file download — and, worse, my "view" tests would still have passed on
status code alone. I caught it by reading the function signature and asserting
`inline`/`attachment` explicitly in the tests, then changed it to
`disposition == 'attachment'`.

**What I did instead:** fixed the helper and wrote tests that assert the actual
`Content-Disposition` header, plus tests that assert storage is **never called**
when access is denied (proving the check happens before the file is fetched).
**Commit:** [`73d73a6`](https://github.com/N-Sai-kiran-nsk/TrustVault/commit/73d73a6) — *feat(documents): server-side access control + streaming*

---

## 2026-12-05 — Audit hash chain: two subtle bugs

**Asked:** Make the audit trail tamper-evident with a SHA-256 hash chain, and
serialise writes so concurrent requests cannot fork the chain.

**Produced:** `AuditLog.compute_hash()` over canonical JSON, `record()`, and
`verify_chain()`.

**What was wrong:**

1. The assistant used `select_for_update()` to lock the last row. On SQLite this
   is unsupported/no-op, and locking "the last row" does nothing when the table
   is empty. I replaced it with a process-level lock **plus** a PostgreSQL
   `pg_advisory_xact_lock` inside the transaction for multi-worker safety.
2. The timestamp used `auto_now_add`, which is filled in at `save()` time —
   *after* I had already computed the hash, so the hash and the stored timestamp
   could disagree and `verify_chain()` would report false tampering. I switched
   to `default=timezone.now` and set the timestamp before hashing.

**What I did instead:** inserted the advisory lock and the explicit timestamp,
then wrote tests that tamper with a row via `QuerySet.update()` (simulating a
direct DB edit) and assert the chain reports the exact broken row.
**Commit:** [`85f3ceb`](https://github.com/N-Sai-kiran-nsk/TrustVault/commit/85f3ceb) — *feat(audit): hash chain with safe write serialisation*

---

## 2026-12-05 — Writing honest security tests

**Asked:** Write Django tests that actually try to break the guarantees, not
tests that just walk the happy path.

**Produced:** `tests/test_access_control.py`, `test_revocation.py`,
`test_audit.py`, `test_uploads_and_listing.py`.

**What was wrong:**

1. After an upload, one test asserted `Document.objects.count() == 1`, but
   `setUp()` had already created a fixture document, so the count was 2. The
   assertion was wrong, not the code. I changed it to filter by the uploaded
   title.
2. The end-to-end lifecycle test only mocked `upload_bytes` and
   `download_bytes`; the delete path made a **real network call** to Supabase
   (`DELETE .../storage/v1/object/...`) during tests. I added a mock for
   `delete_bytes` so the suite is fully offline.

**What I did instead:** fixed both and re-ran the suite until green. The
lifecycle test now asserts *exactly one* audit entry for each of login, upload,
share, view, download, revoke and delete, and that the whole chain verifies.
**Commit:** [`bddea26`](https://github.com/N-Sai-kiran-nsk/TrustVault/commit/bddea26) — *test(security): G1–G5 suite, offline storage mocks*

---

## 2026-12-05 — Deployment configuration and a redirect trap

**Asked:** Make it deployable on Render with a real PostgreSQL database and
private Supabase storage.

**Produced:** `dj-database-url` wiring (`DATABASE_URL`, SQLite fallback),
WhiteNoise, Gunicorn, `build.sh`, `render.yaml`, `/healthz/`.

**What was wrong:** the assistant's first cut enabled `SECURE_SSL_REDIRECT`
whenever `DEBUG=False`. On Render, TLS terminates at the proxy, so without
`SECURE_PROXY_SSL_HEADER` the app would see `http` and redirect forever (or break
the health check). I added `SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO',
'https')` and made the redirect env-controlled. I also made sure the app uses
`DATABASE_URL` in production so SQLite on an ephemeral filesystem does not reset
the audit chain on every deploy.
**Commit:** [`371934e`](https://github.com/N-Sai-kiran-nsk/TrustVault/commit/371934e) — *chore(deploy): Render config, Postgres, WhiteNoise*

---

## 2026-12-05 — Audit completeness review (deliberate choices)

**Asked:** Double-check G5's "exactly one entry per action" claim.

**What I reviewed:** whether a failed storage fetch or a denied request could
create duplicate or misleading entries.

**Decisions I made and can defend:**

- `VIEW`/`DOWNLOAD` are written only after the file is successfully fetched, so
  we never claim a successful access that did not happen.
- Denied attempts write `ACCESS_DENIED` (not `VIEW`/`DOWNLOAD`), so per-action
  counts stay exact and attacks are still visible in the trail.
- Login failures write `LOGIN_FAILED` with the attempted username and no actor.

I encoded these as the `test_full_lifecycle_has_exactly_one_entry_per_action`
test and the denied-access test, rather than trusting the prose.
**Commit:** [`bddea26`](https://github.com/N-Sai-kiran-nsk/TrustVault/commit/bddea26) — *test(audit): exactly-one-entry lifecycle assertions (same suite commit as above)*
