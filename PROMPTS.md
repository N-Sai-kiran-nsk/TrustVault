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

---

## 2026-12-05 — View-only PDF preview vs the browser's save button

**Asked:** A user shared with **view** still saved the PDF through the browser's
own PDF viewer download button, even though `/download/` returned 404. Restrict
it as far as possible.

**Produced:** `documents/preview.py` rasterises each PDF page to a PNG with
`pypdfium2`, burns in a watermark of the viewer's username, and `view_document`
serves that preview HTML to view-only users instead of the original file. A new
`preview_page` endpoint serves only rendered page images. Download-capable users
still receive the original PDF.

**What was wrong / what I changed:** the first implementation only protected the
download endpoint; the inline PDF still exposed the browser viewer's save action.
I changed the view-only path to never send the raw bytes at all. I pinned
`pypdfium2` and `Pillow` (checking that Linux wheels exist for Python 3.14) and
documented the honest residual risk: a viewer can still screenshot the rendered
page, but cannot obtain the original PDF.

**Commit:** [`5521ee3`](https://github.com/N-Sai-kiran-nsk/TrustVault/commit/5521ee3) — *feat(preview): rasterise view-only PDFs to block browser downloads*

---

## 2026-12-05 — Pre-submission adversarial review

**Asked:** "Make sure everything matches G1–G5 and withstands every possible
attack from reviewers."

**What the review found:**

1. The Django admin was writable for `Document` and `DocumentShare`. A staff user
   could create a share or hard-delete a document there without an audit entry,
   bypassing G4/G5. Both admin classes (and the share inline) are now read-only.
2. `AuditLog.actor` and `target_user` used `SET_NULL`. Deleting a user would
   rewrite hashed ids and silently break the chain. They now use `PROTECT`.
3. `AuditLog` only blocked instance `save()`/`delete()`; `QuerySet.update()` and
   `delete()` still worked. A custom manager/queryset now blocks `create`,
   `update`, `delete`, `bulk_create` and `bulk_update`, so `record()` is the only
   append path. The tamper tests now use raw SQL to simulate a database edit.
4. `ShareForm` used `User.objects.get(username__iexact=...)`. Two accounts
   differing only in case would raise `MultipleObjectsReturned` (HTTP 500). It
   now prefers an exact match and rejects an ambiguous case-insensitive match.
5. `revoke_document` passed a raw POST `user_id` into the ORM; a non-integer
   produced a 500. It is validated now.
6. View-only images and text were still served as the original files. Images are
   now re-rendered with a watermark and text is escaped into an HTML preview, so
   view-only users no longer receive original bytes.
7. A malicious PDF could declare an enormous page and exhaust memory during
   rasterisation. Rendering now caps the longest edge and pixel count; image
   previews cap decompression size.
8. There was no login rate limiting. A cache-backed IP/username throttle now
   returns 429 after 10 failures in 5 minutes (configurable).
9. Uploaded filenames were displayed raw and delete removed storage before the
   database commit. Filenames are sanitised; delete now commits first and removes
   storage afterwards. Failed DB writes clean up the uploaded object.
10. Login ignored `next`; it now honours only same-host redirects.

**Result:** full suite grew from 54 to **71 tests**, all passing. See
`test_hardening.py` for the new adversarial cases.

**Commit:** [`a5244ef`](https://github.com/N-Sai-kiran-nsk/TrustVault/commit/a5244ef) — *fix(security): pre-submission hardening*

---

## 2026-12-05 — Accessibility audit, branded error pages, and list search/pagination

**Asked:** Audit templates and forms for accessibility and UI gaps (contrast,
focus visibility, skip-link, landmark/table/message semantics, form error
associations, registration `autocomplete`), add branded `403`/`404`/`500` error
pages and handlers, and add search and pagination to the document lists.

**Produced:** `config/forms.py` (`AccessibleFormMixin`), `templates/includes/form_field.html`,
`templates/includes/pagination.html`, `templates/403.html`, `templates/404.html`,
`templates/500.html`, and updated templates/views across `accounts`, `documents`,
and `audit`.

**What was wrong:**

1. `AccessibleFormMixin.__init__` iterated `self.fields.values()` and read
   `field.id_for_label`. On a Django `Form`, `self.fields` holds `Field`
   objects, not `BoundField` objects — `Field` has no `id_for_label`, so
   instantiating `RegistrationForm`, `DocumentUploadForm`, or `ShareForm`
   raised `AttributeError`.
2. `my_documents.html` and `shared_documents.html` were switched to render
   `page_obj` and `query`, while `documents/views.py` still returned unpaginated
   `documents` and `shares` keys, which caused both listing pages to appear
   empty.
3. `documents/templates/documents/detail.html` opened `<div class="table-wrap">`
   without a closing `</div>`, `audit/templates/audit/logs.html` lacked
   `.table-wrap`, `<caption>`, `scope="col"`, and `<nav aria-label="Pagination">`,
   and Django's default CSRF rejection did not use the branded `403.html`.

**What I did instead:**

- Switched `AccessibleFormMixin` to read `self[name].id_for_label` and only add
  `role="alert"` on error containers when errors are present.
- Implemented `Q` search (`?q=`) and 20-item `Paginator` (`page_obj`, `query`) in
  `my_documents` and `shared_documents`.
- Fixed the unclosed `.table-wrap` in `detail.html`, added full table/nav/live
  region semantics to `logs.html` and `preview.html`, wired `CSRF_FAILURE_VIEW`
  (`config.views.csrf_failure`) plus explicit `handler403`/`handler404`/`handler500`,
  and added tests for form accessibility, search/pagination, and `DEBUG=False`
  error pages.

**Result:** full suite grew from 71 to **75 tests**, all passing, and verified
live on Render (`/healthz/`, `/accounts/login/`, `/accounts/register/`, and `404`).

**Commits:** [`6274048`](https://github.com/N-Sai-kiran-nsk/TrustVault/commit/6274048) — *feat(ui): accessibility semantics, form error links, and branded error pages* · [`2521590`](https://github.com/N-Sai-kiran-nsk/TrustVault/commit/2521590) — *feat(documents): add search, pagination, and UI/error page tests*

---

## 2026-12-07 - Real email auth, OTP/password recovery, peer recovery, and UI redesign

**Asked:** "why is this file name d reset your trustvault password there.Delete that and implement real email supporting sysytem to verify user records through emails.And also if user forgets his password.Enable him to reset the password with OTP and also by peer authentication.Also change the UI completely with good functionalities and accessibility for all age groups handling and homepage should be smooth rolled and attractive for the users with all functionalities included.And include transitions and animations for users guidance as well.The complete project should be simple and clear to the audience and should be in a way that evryone could handle this easily."

**Follow-up:** "commit these changes and push as there is a tracking of commit history. and update prompts, which I have used till now before committing it to github." (shared the `accounts_peerrecoveryrequest` missing-table traceback from running the server before applying migrations.)

**What was found / fixed:**
- `Reset your TrustVault password` (workspace root and project root) was a stray file containing `TrustVault\accounts\templates\accounts\password_reset_subject.txt` (likely from a bad shell redirect). Both copies were deleted; the real subject template remains at `accounts/templates/accounts/password_reset_subject.txt`.

**Produced:**
- Real email verification / login 2FA / password-reset OTP support wired through Django email backends (`config/settings.py`, `.env.example`, `accounts/email_backends.py`, `accounts/otp.py`, `accounts/backends.py`). SMTP is used when configured; console fallback remains for local dev.
- Password reset hub with three options: email code (OTP), email link (existing token flow), and peer/trusted-contact recovery (`accounts/forms.py`, `accounts/views.py`, `accounts/urls.py`, new templates under `accounts/templates/accounts/`).
- OTP password reset validates the new password before consuming the code and does not leak account existence.
- Peer recovery: `TrustedContact` and `PeerRecoveryRequest` models + migration (`accounts/models.py`, `accounts/migrations/0002_peer_recovery.py`), trusted-contact management/approval pages, and an approval-gated password reset flow.
- Full UI redesign (`templates/base.html`, auth/document/audit/error templates, form include) with clearer plain language, larger targets, labels/help/errors, skip link/focus-visible/ARIA/live regions, responsive layout, and subtle reduced-motion-safe animations.
- Test compatibility updates for new auth defaults (`tests/test_hardening.py`); email-auth tests added (`tests/test_email_auth.py`).

**What was wrong:**
- `password_reset_hub` POST compatibility for legacy password-reset tests did not redirect as expected after the hub refactor.
- Unverified-user login was not safely reachable when the backend rejected inactive users; OTP verification/login 2FA lacked throttling and audit logging for failed guesses.
- The 0002 peer-recovery migration index names drifted from Django's generated names (`makemigrations --check --dry-run` reported a rename).
- Error templates still had mojibake apostrophes and `500.html` depended on `base.html` context.
- Peer recovery allowed account/contact enumeration and lacked request throttling/session binding; approvals were not audit logged.

**What I did instead:**
- Made `password_reset_hub` delegate POSTs to the safe Django reset view, fixed reset tests to use the explicit email-reset endpoint and added a hub smoke test.
- Added safe inactive-user password-match handling, OTP throttle/audit logging, safe defaults for `REQUIRE_EMAIL_VERIFICATION`/`REQUIRE_LOGIN_2FA` (`False` unless explicitly enabled), and neutral peer-recovery responses with session-bound confirmation.
- Aligned `0002_peer_recovery.py` index names, fixed template encoding/404 auth-aware CTA, made `500.html` standalone, and added focused tests for the new auth/recovery paths.

**Notes:** New migrations must be applied (`python manage.py migrate`). The reported `no such table: accounts_peerrecoveryrequest` traceback was caused by running the server before applying the new accounts migrations.

**Commits:** [`f99cd35`](https://github.com/N-Sai-kiran-nsk/TrustVault/commit/f99cd35) - *feat(accounts): add email OTP and peer recovery auth flows* ? [`ffda5a8`](https://github.com/N-Sai-kiran-nsk/TrustVault/commit/ffda5a8) - *feat(documents): add expiring shares and sharing UX updates* ? [`7d0133f`](https://github.com/N-Sai-kiran-nsk/TrustVault/commit/7d0133f) - *feat(ui): improve audit tools and accessibility polish*

---

## 2026-12-07 - Real email delivery (Gmail SMTP) guidance

**Asked:** "I didn't receive reset code when entered an active email."

**Follow-ups:** "give solution to this and clearly define the steps for me to achieve real time mail sending,receiving,and reset links,otps and every possible things." / "this should work for every users for resetting new password and every things regarding to emails." / "eloborate step 1 with baby steps" / "I implemented option A it is working properly.And will it work for every users too." / "is it free" / "I prefer option A for now as it is a challenge project not fully ready deployment project for development into real world." / "at presnt commit curent changes and update recent prompt and push to github."

**What was found / fixed:**
- Real delivery depends on SMTP configuration. With default console email backend (no `EMAIL_HOST` configured), reset codes/links are printed to the runserver terminal instead of being emailed.
- For every user to receive reset mail, the account must be active and have the matching saved email/username; SMTP credentials must be valid and the server restarted after `.env` changes.

**Produced:**
- Step-by-step Gmail SMTP (Option A) setup guidance (2-Step Verification + App Password + `.env` values + restart/test checks) and production notes (Option C provider/domain for reliable delivery).
- Small dev-only hint in `accounts/views.py`: when DEBUG uses console email backend, password-reset OTP flow shows that the code was printed in the server terminal.

**Result:** User confirmed Gmail SMTP Option A is working locally. For challenge/dev use this is acceptable; for reliable production delivery use a verified domain/provider (SendGrid/Mailgun/SES).

---

## 2026-12-07 - Obsidian/Cobalt anti-similarity redesign + auth reset hardening (`7b9a5d9`)

**Asked:** "CRITICAL: The current UI is still visually similar to the reference product. Redesign it so it is unmistakably original while preserving all existing behavior and security guarantees. ... Make the UI feel like a serious private workspace, not a consumer template. ... Apply this Snovasys Obsidian & Royal Cobalt/Emerald design system ..." (full redesign spec: extract inline CSS/JS from `templates/base.html` into `static/css/vault.css` and `static/js/vault.js`, replace top navbar with persistent left sidebar + light top utility bar, original octagonal vault emblem, dashboard KPI strip + 2-column workspace grid + recent security activity, centered single-column auth vault card with step indicator, no split-screen auth shell, G1-G5 invariants unchanged, Django URL names/CSRF unchanged, `collectstatic --noinput` passes).

**Follow-ups:** "What did we do so far?" / "add the prompts I used till now and the real ones and also commit the changes and push the application to github."

**Produced (`7b9a5d9`):**
- Extracted inline shell CSS/JS into `static/css/vault.css` and `static/js/vault.js` (loaded via `{% static %}`); removed inline scripts from `upload.html` and OTP templates by moving behavior to `vault.js`.
- Rebuilt `templates/base.html` as an Obsidian Slate sidebar workspace shell (desktop left nav rail, mobile drawer toggle, top utility bar, logout POST/CSRF preserved).
- Redesigned dashboard (`accounts/views.py`, `accounts/templates/accounts/dashboard.html`) with `trusted_contacts_count`/`audit_total_count`, 3 KPI cards, pending-recovery alert, 2-column workspace (recent documents/shared + recent security activity + account protection summary).
- Replaced auth/recovery split-screen templates with centered single-column vault cards and compact step indicators (login/register/verify/reset hub/email-link/OTP/peer recovery/wait/confirm/complete).
- Auth hardening: `password_reset_otp_request` now throttles and sets `pwreset_started` for both known/unknown identifiers (anti-enumeration); `password_reset_otp_confirm` requires `pwreset_started`, throttles/audits failed OTP attempts, returns `resend_seconds` on all renders, and clears reset-session state on completion. Peer recovery request now uses a neutral session banner/status flow (`peer_recovery_requested`) to avoid exposing eligibility from session state.

**Verification:** `manage.py check` (0 issues), `manage.py makemigrations --check --dry-run` (no changes), `manage.py collectstatic --noinput` (pass), targeted tests (`tests.test_pages`, `tests.test_email_auth`, `tests.test_audit`). Note: `STORAGES['staticfiles']` was left unconditionally set to `CompressedManifestStaticFilesStorage`, and document/audit/error templates were not yet migrated.

---

## 2026-12-07 - Live review audit, staticfiles test fix, UI migration completion, and validation hardening (`7681084`, `5b60355`)

**Asked:** Live browser inspection across `/` (login), `/accounts/password-reset/code/confirm/`, `/accounts/dashboard/`, and full app review ("check this now and improve validations along with suggestions. Ensure everything matches problem statement... Don't overwrite code or collapse what is already being included. ... Help me complete this project entirely.") plus consolidating fixes from review into clean commits without rewriting git history.

**Gaps caught during review:**
- `STORAGES['staticfiles']['BACKEND']` was set unconditionally to `whitenoise.storage.CompressedManifestStaticFilesStorage`, causing `manage.py test` (`DEBUG=False` without prebuilt manifest) to fail with `ValueError: Missing staticfiles manifest entry for 'css/vault.css'`.
- `documents/templates/documents/*.html`, `audit/templates/audit/logs.html`, `trusted_contacts.html` (duplicate `{% extends %}` / broken markup), `recovery_approvals.html`, and `templates/403.html` / `404.html` / `500.html` still used legacy CSS classes missing from `static/css/vault.css`, while `500.html` extended `base.html` and the SVG mark needed an unmistakable vault-dial emblem.
- Validation gaps in `RegistrationForm`, `DocumentUploadForm`, `ShareForm` + `DocumentShare`, `PeerResetConfirmForm`, `trusted_contact_add`, and search/login bounds.

**Produced (`7681084`, `5b60355`):**
- `config/settings.py` (`7681084`): Use `CompressedManifestStaticFilesStorage` only in non-test production (`not DEBUG and 'test' not in sys.argv`), and `StaticFilesStorage` during `DEBUG` or `manage.py test`.
- UI completion & accessibility (`7681084`): Added `templates/includes/brand_mark.html` octagonal vault-dial SVG mark across shell and auth templates; expanded `static/css/vault.css` with `.search-form`, `.inline-actions`, `.pagination`, `.share-grid`, `.share-submit`, `.preview-frame`, `.text-preview`, and `.confirm-dialog`; migrated `documents/templates/documents/*.html`, `audit/templates/audit/logs.html`, `trusted_contacts.html`, `recovery_approvals.html`, and `403.html`/`404.html`/`500.html` (standalone); upgraded `data-confirm` in `templates/base.html` and `static/js/vault.js` to an accessible `<dialog>` confirmation modal.
- Validation hardening & tests (`5b60355`):
  - `accounts/forms.py`: Added `RegistrationForm.clean_username` (strip whitespace, reject blank, enforce case-insensitive uniqueness); stripped/required `username` in `PeerResetRequestForm` and `PeerResetConfirmForm`; removed unused `request_id` field from `PeerResetConfirmForm` (and dead check in `accounts/views.py`).
  - `documents/forms.py` & `documents/views.py`: Added `DocumentUploadForm.clean_title` (reject blank/whitespace-only titles); strengthened `clean_file` (full-file size check, full-file NUL-byte scan + strict UTF-8 decode on `.txt`, Pillow `Image.verify()` with `MAX_IMAGE_PIXELS` decompression-bomb cap on `.png`/`.jpg`/`.jpeg`) plus server-side `len(file_bytes)` check in `upload_document`.
  - `documents/models.py`, `documents/forms.py`, `documents/views.py`: Added `DocumentShare.is_expired`, restricted `ShareForm` recipients to `is_active=True`, surfaced explicit share validation errors across PRG redirects, and capped `?q=` (`[:150]`) in document/audit search views and `username` (`[:254]`) in `login_view`.
  - `accounts/views.py`: Updated `trusted_contact_add` to prefer exact username match and reject ambiguous case-insensitive matches.
  - Added unit/integration tests across `tests/test_uploads_and_listing.py`, `tests/test_hardening.py`, `tests/test_email_auth.py`, and `tests/test_pages.py`.

**Verification:** `.\venv\Scripts\python.exe manage.py check` (0 issues), `manage.py makemigrations --check --dry-run` (No changes detected), `manage.py collectstatic --noinput --clear` (132 static files copied), and `manage.py test` (`Ran 100 tests — OK`).

---

## 2026-12-07 - Post-deployment password reset email link fix (`06df096`)

**Asked:** "after deployment password rest link is not working."

**What was found:**
- Render Free web services block outbound SMTP ports (`25`, `465`, `587`), so Gmail SMTP (`smtp.gmail.com:587`) fails after deployment even though it works locally (and if `EMAIL_HOST` is omitted in Render env vars, Django defaults to `console` backend).
- Django's `PasswordResetForm.send_mail()` caught transport exceptions internally without re-raising, so `SafePasswordResetView` never caught the failure and still redirected to `"Check your email"` (`password_reset_done`) even when no reset email could be delivered.

**Produced (`06df096`):**
- `accounts/email_backends.py` + `config/settings.py` + `render.yaml` + `.env.example`: Added zero-dependency HTTPS REST email backends (`BrevoEmailBackend` and `ResendEmailBackend` over port `443`) plus auto-selection when `BREVO_API_KEY` or `RESEND_API_KEY` is configured (`EMAIL_BACKEND=brevo` / `resend`).
- `accounts/forms.py` + `accounts/views.py`: Overrode `EmailPasswordResetForm.send_mail` to propagate delivery errors up to `SafePasswordResetView.form_valid`, which now logs the error, flashes a clear failure message, and redirects back to `password_reset_email` instead of falsely claiming an email was sent; also logs a warning when `console` backend is active in `DEBUG=False`.
- `tests/test_email_auth.py` & `README.md`: Added mocked offline tests for `BrevoEmailBackend`, `ResendEmailBackend`, and `SafePasswordResetView` delivery-failure surfacing; updated Render/email docs and test count (`103 tests`).

**Verification:** `.\venv\Scripts\python.exe manage.py check` (0 issues), `manage.py makemigrations --check --dry-run` (No changes detected), and `manage.py test` (`Ran 103 tests — OK`).

---

## 2026-12-07 - Brevo HTTPS configuration, live deployment check, and final sync (`f7f6a3f`)

**Asked:**
- "there is no senders and IP option" (`https://app.brevo.com/`)
- "Generate new API Key ... Access: Full vs Restricted ... Permissions"
- "`DEFAULT_FROM_EMAIL = TrustVault <your-verified-sender@gmail.com>` I should paste like this only or remove <> this" / "`DEFAULT_FROM_EMAIL = TrustVault your-verified-sender@gmail.com`"
- "`https://trustvault-4vww.onrender.com` check this and don't change or modify existing or create new directories"
- "push all code to github and update prompts.md with the latest prompts as well"

**Produced:**
- Guided least-privilege Brevo configuration: direct paths (`/senders`, `/settings/keys/api`), Restricted API key scoped strictly to **Transactional email → All** (all other permissions `None`), and RFC-valid `DEFAULT_FROM_EMAIL` (`TrustVault <verified-sender@gmail.com>` with `< >` preserved or plain email address).
- Ran read-only live HTTPS verification against `https://trustvault-4vww.onrender.com` (zero local file or directory changes) and synced local `main` with remote README commit `f7f6a3f` before updating `PROMPTS.md`.

**Verification (live):**
- `/healthz/` returned `200 OK` (`{"status": "ok"}`) with `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Strict-Transport-Security`, and `Referrer-Policy: same-origin`.
- `/`, `/accounts/login/`, `/accounts/register/`, `/accounts/password-reset/`, `/accounts/password-reset/email/`, `/accounts/password-reset/code/`, `/accounts/password-reset/peer/`, and `/accounts/reset/MQ/invalid-token/` all returned `200 OK`; hashed `/static/css/vault.*.css` and `/static/js/vault.*.js` returned `200 OK`; CSRF POST checks on `/accounts/password-reset/email/` and `/accounts/password-reset/code/` succeeded cleanly; `/does-not-exist-check/` returned branded `404`.
- Note: Chrome DevTools UI attachment could not connect (`DevToolsActivePort` inactive), so visual DOM inspection was skipped while HTTPS endpoints and asset responses were verified directly.
