# TrustVault — Threat Model

This document lists the ways an attacker could try to reach a document that is
not theirs, or rewrite the record of what happened, and how the code stops each
attempt. Every mitigation names the code that implements it and the automated
test that proves it.

## Assets and trust boundaries

- **Assets:** the files in private storage; the sharing grants in the database;
  the audit trail; user credentials and sessions.
- **Trust boundary:** the browser is untrusted. Templates and JavaScript only
  *display* state. Every access decision is made again on the server.
- **Privileged secrets:** the Supabase service key and Django secret key live in
  server environment variables only. `.env` is git-ignored. The service key is
  never sent to the browser.

## Attacker model

An authenticated ordinary user (the tester), plus an anonymous visitor. They can
read all HTML/JS, replay any URL, change ids, call endpoints directly with curl,
reuse old links, and tamper with requests. They do **not** have shell access to
the server or the database.

## Threats and mitigations

### 1. IDOR / guessing a document id (G1)

- **Attack:** change a UUID in `/documents/<id>/`, `/view/`, `/download/` to a
  document you were never given.
- **Mitigation:** `documents/permissions.py:effective_permission` is called on
  every one of those routes. If it returns `None`, the view raises `Http404`
  **before** touching storage. We return 404 rather than 403 so the attacker
  cannot even confirm the document exists. Ids are random UUIDv4, not sequential.
- **Tests:** `test_access_control.AccessControlTests.test_stranger_cannot_view`,
  `..._cannot_download`, `..._cannot_open_detail`, `test_unknown_uuid_is_rejected`.
  These also assert that storage was **never called** for a denied request.

### 2. Reaching files directly in storage (G1)

- **Attack:** hit the Supabase bucket URL directly or keep a signed URL.
- **Mitigation:** the bucket is **private**; the app never generates public or
  signed URLs. Bytes are fetched server-side inside `documents/storage.py` and
  streamed only after the permission check in `documents/views.py`.
- **Tests:** the denied-access tests above assert `download_bytes` is not called.
  Manual check during deployment: opening a raw object URL in a private window
  must return access denied.

### 3. Permission escalation: view user downloads (G3)

- **Attack:** a user shared with **view** calls the download endpoint, or opens
  the inline PDF and uses the browser viewer's own save/download button.
- **Mitigation:** `view_document` and `download_document` are separate views with
  separate checks (`can_view` vs `can_download`). `can_download` requires the
  `download` grant (or ownership/admin). For view-only requests the original
  bytes are never served: PDFs are rasterised to watermarked PNGs, images are
  re-rendered/watermarked, and text is rendered as escaped HTML in a preview
  template (`documents/preview.py`, `documents/views.py`). Raw bytes go only to
  download-capable users.
- **Residual risk:** a viewer can still screenshot or copy displayed content.
  That cannot be prevented for content displayed in a browser; the original
  file is not exposed.
- **Tests:** `test_view_permission_cannot_download`,
  `test_view_permission_can_view` (asserts the raw PDF bytes are absent),
  `test_view_permission_can_load_preview_page`,
  `test_stranger_cannot_load_preview_page`,
  `test_download_permission_can_download`,
  `test_hardening.PreviewLeakTests.test_view_only_image_never_returns_original_bytes`,
  `test_hardening.PreviewLeakTests.test_view_only_text_is_rendered_as_html_preview`.

### 4. Non-owner shares / revokes / deletes (G4)

- **Attack:** name someone else's document id and POST to `/share/`, `/revoke/`
  or `/delete/`.
- **Mitigation:** all three views call `can_manage()` (owner or admin) and return
  404 otherwise. State-changing endpoints accept only `POST`
  (`@require_POST`) and require a valid CSRF token.
- **Tests:** `test_non_owner_cannot_share`, `test_non_owner_cannot_revoke`,
  `test_non_owner_cannot_delete`, `test_state_changing_endpoints_require_post`,
  `test_admin_has_full_access`.

### 5. Reusing a link after access is revoked (G2)

- **Attack:** the user saves `/download/` while shared, waits for the owner to
  revoke, then replays it.
- **Mitigation:** there is no share token to expire. Each request re-reads the
  `DocumentShare` row. Revoking deletes the row, so the very next request finds
  no grant and returns 404. Protected document views use `@never_cache`
  (`no-store`, `no-cache`, `private`) and the base template forces a reload when
  a page is restored from the browser's back-forward cache, so Back/Previous
  cannot replay a stale copy. Content already rendered on screen stays visible
  until the user navigates or refreshes — that is a browser limitation, not a
  server-side grant.
- **Tests:** `test_revocation.RevocationTests.test_all_paths_refused_immediately_after_revoke`
  reuses the exact URLs that worked seconds earlier and asserts storage is not
  called; `test_preview_page_refused_after_revoke` covers the rendered preview;
  `test_view_only_preview_is_not_cached` and `test_preview_image_is_not_cached`
  assert the cache headers; `test_regranting_restores_access` shows grants are
  live, not cached.

### 6. Audit tampering (G5)

- **Attack:** edit or delete audit rows through the app or admin to hide activity.
- **Mitigation:**
  - `AuditLog.save()` refuses to update an existing row; `AuditLog.delete()`
    raises. The custom manager/queryset also blocks `create()`, `update()`,
    `delete()`, `bulk_create()` and `bulk_update()`, so only
    `audit.services.record()` can append (and it maintains the hash chain).
  - `actor` and `target_user` use `on_delete=PROTECT`. Deleting an account can
    otherwise silently rewrite hashed ids and break the chain.
  - The Django admin registration is fully read-only: no add/change/delete
    (`audit/admin.py`). Document and share admin views are read-only too, so an
    admin cannot bypass the audited app views.
  - There is no application route that updates or deletes audit rows.
  - Each row stores `prev_hash` and `entry_hash` (SHA-256 over canonical fields).
    `audit/services.py:verify_chain()` recomputes the chain; the audit page shows
    a green/red integrity banner.
- **Tests:** `test_tampering_with_a_field_is_detected`,
  `test_tampering_with_prev_hash_is_detected`,
  `test_entries_cannot_be_updated_through_model`,
  `test_entries_cannot_be_deleted_through_model`,
  `test_queryset_bulk_mutations_are_blocked`,
  `test_user_with_audit_history_cannot_be_deleted`,
  `test_admin_exposes_audit_as_read_only`. The tamper tests use raw SQL
  (bypassing every ORM guard, simulating a direct DB edit) and prove the chain
  check catches it.

### 7. Audit gaps or duplicates (G5)

- **Attack / risk:** an action happens but no row is written, or two rows are
  written.
- **Mitigation:** each action calls `audit.services.record()` exactly once at the
  point of success. `record()` serialises chain growth with a process lock and a
  PostgreSQL advisory lock (`pg_advisory_xact_lock`) inside a transaction, so
  concurrent writers cannot fork the chain.
- **Tests:** `test_login_writes_exactly_one_entry`,
  `test_upload_writes_exactly_one_entry`,
  `test_share_and_revoke_write_one_entry_each`,
  `test_view_and_download_write_one_entry_each`, and the end-to-end
  `test_full_lifecycle_has_exactly_one_entry_per_action` which asserts one entry
  per action across the whole lifecycle and a valid chain.

### 8. Accessing deleted documents

- **Attack:** replay a URL after the owner deletes the document.
- **Mitigation:** delete is a soft delete (`is_deleted`, `deleted_at`); every
  query filters `is_deleted=False`, and `effective_permission` returns `None` for
  deleted documents. Storage is also asked to remove the object.
- **Tests:** `test_owner_can_delete_and_document_becomes_unreachable`.

### 9. Cross-site request forgery

- **Attack:** make a logged-in owner's browser POST a share/revoke/delete.
- **Mitigation:** Django `CsrfViewMiddleware`; every form includes
  `{% csrf_token %}`; state-changing views are POST-only; cookies are
  `SameSite=Lax`.
- **Tests:** `test_hardening.CsrfEnforcementTests` runs with
  `Client(enforce_csrf_checks=True)` and proves a POST without a token gets 403
  while a request with the token succeeds; POST-only is covered by
  `test_state_changing_endpoints_require_post`.

### 10. Stored XSS through an uploaded file

- **Attack:** upload HTML/SVG/JS and get it served inline so it runs on the app
  origin.
- **Mitigation:** only PDF/PNG/JPG/TXT are accepted, with extension + magic-byte
  checks (`documents/forms.py`). Responses set the stored content type with
  `X-Content-Type-Options: nosniff` and force `inline`/`attachment` via
  `Content-Disposition`. HTML cannot be uploaded. Uploaded filenames are reduced
  to a sanitised basename before storage/display. View-only text is rendered by
  Django's autoescaping template engine, never as a raw file. Filenames are
  passed through Django's `content_disposition_header`.
- **Tests:** `test_fake_pdf_contents_rejected`, `test_disallowed_extension_rejected`,
  `test_hardening.InputValidationTests.test_uploaded_filename_is_sanitised`,
  `test_hardening.PreviewLeakTests.test_view_only_text_is_rendered_as_html_preview`.

### 11. MIME spoofing / malicious upload

- **Attack:** name a `.exe` `invoice.pdf`, or upload a huge file.
- **Mitigation:** extension whitelist, magic-byte prefix checks, 10 MB limit in
  the form **and** server upload limits in settings.
- **Tests:** `test_fake_pdf_contents_rejected`, `test_oversize_file_rejected`,
  `test_disallowed_extension_rejected`, `test_valid_text_file_accepted`.

### 12. Path traversal in storage keys

- **Attack:** influence the object key to overwrite another user's file.
- **Mitigation:** storage keys are generated server-side as
  `users/<user_id>/<uuid><extension>`; the original filename is only stored as
  metadata and never used as a path.
- **Tests:** upload tests assert the generated path ends with the expected
  extension; the key never contains user input.

### 13. SQL injection

- **Mitigation:** all queries use the Django ORM with parameter binding; no raw
  SQL with user input. The only raw SQL is the constant-key advisory lock.
- **Tests:** not separately fuzzed; the ORM removes the class of bug.

### 14. Session / credential attacks

- **Mitigation:** Django auth with PBKDF2 password hashing, HttpOnly session
  cookies, `SameSite=Lax`, `Secure` cookies and HSTS/SSL redirect in production.
  Login failures are audited (`LOGIN_FAILED`). A cache-backed throttle locks an
  IP/username pair after `LOGIN_THROTTLE_MAX_ATTEMPTS` failures for
  `LOGIN_THROTTLE_WINDOW` seconds and returns 429.
- **Tests:** `test_failed_login_is_recorded`, `test_login_writes_exactly_one_entry`,
  `test_hardening.LoginThrottleTests`.
- **Residual risk:** the cache is shared by all workers on one instance in
  production. Use Redis/Memcached in a multi-instance deployment so counters are
  global.

### 15. Enumeration via error differences

- **Mitigation:** unauthorised document access always returns 404, whether the
  document exists or not, so responses do not leak existence. Password-reset
  OTP confirmation never shows the account's real masked address, duplicate
  registration returns one generic non-field error, and peer recovery uses an
  opaque decoy request so eligible and ineligible usernames produce the same
  status page.

### 16. Clickjacking / sniffing / content injection

- **Mitigation:** `X-Frame-Options: DENY`, `SECURE_CONTENT_TYPE_NOSNIFF`,
  `Referrer-Policy: same-origin`, `Permissions-Policy`, and a nonce-based
  Content-Security-Policy (`config/settings.py`). No inline event handlers are
  used by the application templates.

### 17. Secret leakage

- **Mitigation:** `.env` is git-ignored; `.env.example` has placeholders. The
  Supabase service key is server-only. Production fails closed if
  `DJANGO_SECRET_KEY` is missing while `DEBUG=False`, and refuses to start on
  Render if `DJANGO_DEBUG=True`.

### 18. Admin bypassing the audited app views

- **Attack:** a staff user uses Django admin to create/delete a share or
  hard-delete a document, producing no audit entry.
- **Mitigation:** `DocumentAdmin` and `DocumentShareAdmin` are read-only
  (no add/change/delete), and the share inline is read-only. All mutations go
  through the audited app views.
- **Tests:** `test_hardening.AdminIsReadOnlyTests`.

### 19. Resource exhaustion through preview rendering

- **Attack:** upload a PDF with an enormous declared page size, or an image with
  a decompression bomb, then request a view-only preview to exhaust server CPU
  or memory.
- **Mitigation:** PDF rendering caps the longest edge (3000 px) and total pixels
  (12 MP) by choosing a safe scale; image previews reject images above 40 MP and
  thumbnail to 2000 px; preview responses are cached with `no-store` and only
  rendered on demand.
- **Tests:** covered by the preview tests; the caps are enforced in
  `documents/preview.py`.

## Guarantee → test matrix

| Guarantee | Primary tests |
| --- | --- |
| G1 | `test_stranger_cannot_view`, `test_stranger_cannot_download`, `test_stranger_cannot_load_preview_page`, `test_unknown_uuid_is_rejected`, `test_uploaded_document_is_private_by_default` |
| G2 | `test_all_paths_refused_immediately_after_revoke`, `test_regranting_restores_access` |
| G3 | `test_view_permission_cannot_download`, `test_view_permission_can_view`, `test_view_permission_can_load_preview_page`, `test_download_permission_can_download` |
| G4 | `test_non_owner_cannot_share`, `test_non_owner_cannot_revoke`, `test_non_owner_cannot_delete` |
| G5 | `test_full_lifecycle_has_exactly_one_entry_per_action`, `test_tampering_with_a_field_is_detected`, `test_tampering_with_prev_hash_is_detected`, `test_queryset_bulk_mutations_are_blocked`, `test_user_with_audit_history_cannot_be_deleted`, append-only tests |

Run everything with:

```bash
python manage.py test
```

## Residual risk (honest limitations)

- **Direct database access.** Hash chaining makes editing history *detectable*;
  it does not make it physically impossible for someone with database
  credentials. A stronger design would anchor the latest hash somewhere external
  (e.g. periodically publish it) or use append-only infrastructure. Out of scope
  here.
- **Multi-process chain writes.** Serialisation uses a process lock plus a
  PostgreSQL advisory lock. This is correct for the expected low write volume but
  is not a distributed transaction manager.
- **Rate limiting scope.** Login throttling is cache-backed. Production uses a
  filesystem cache shared by all Gunicorn workers on the instance; use a shared
  cache (Redis/Memcached) in a multi-instance deployment.
- **Admin trust (confirmed product decision).** Admins are trusted operators
  with full document view/download/manage access, matching `can_manage` and the
  client's chosen policy. If this changes, switch `effective_permission` to
  metadata/audit-only admin access while keeping management separate. The
  emergency/future option is documented so the decision is explicit to reviewers.
- **Storage provider compromise.** If the Supabase service key leaked, an
  attacker could read the bucket directly. The key is kept out of the repo and
  the browser, and should be rotated if exposed.
- **File content is not scanned for malware.** Files are type-checked, not
  antivirus-scanned.
- **PDF JavaScript.** PDFs can contain active content rendered by the browser's
  PDF viewer; we serve them with `nosniff` and no inline HTML. Full sandboxing of
  PDF viewers is browser-dependent.
- **In-flight revocation race.** A request that has already passed its
  permission check may finish after a concurrent revoke commits. Every *new*
  request after the revoke fails; closing the last few milliseconds would need
  per-document locking around the stream.


## Email OTP and peer recovery

| Threat | Mitigation | Residual risk |
| --- | --- | --- |
| OTP brute force | OTPs are hashed, expire, have max-attempt limits, and verification/login endpoints are cache-throttled and audit failed attempts. | Shared cache should be used in multi-instance production. |
| Account enumeration (reset/recovery) | Password reset and peer recovery return neutral responses; inactive-user login only diverts after a correct password match. | Timing differences may remain at infrastructure layers. |
| Peer recovery abuse | Recovery requests are throttled, neutral, session-bound for confirmation, time-limited, and require trusted-contact approval. Approval/reset actions are audit logged. | A compromised trusted contact can approve a malicious request; users must choose trusted contacts carefully. |
| Email delivery failure / misconfiguration | Email verification and login 2FA default to off unless explicitly enabled; SMTP failures are handled with generic user messaging. | Operators must configure SMTP correctly before enabling required email auth. |
| CSV formula injection in audit export | CSV export prefixes dangerous leading characters (`=`, `+`, `-`, `@`). | Spreadsheet tools may still interpret data unusually; export is admin/owner scoped. |
| Stale share access | Shares can expire (`expires_at`) and expired grants (`DocumentShare.is_expired`) are denied by server-side permission checks and surfaced clearly in share views. | Existing sessions/tokens are not used; access is checked per request. |
| Corrupt, binary-spoofed, or decompression-bomb uploads | `DocumentUploadForm` enforces `MAX_UPLOAD_SIZE`, scans full `.txt` uploads for NUL bytes and valid UTF-8, runs Pillow `Image.verify()` with `MAX_IMAGE_PIXELS` bounds on PNG/JPEG files, and rejects whitespace-only titles. | Zero-day parser bugs in image codecs remain bounded by Pillow limits and attachment-only downloads (`nosniff`). |
| Ambiguous or inactive share/contact targets | `RegistrationForm` enforces case-insensitive username uniqueness; `ShareForm` restricts recipients to active users and preserves field-level validation feedback via PRG; `trusted_contact_add` rejects ambiguous case-insensitive matches. | Pre-existing legacy accounts with duplicate casing are flagged on login/share until resolved by an admin. |
