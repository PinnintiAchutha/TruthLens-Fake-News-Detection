# TruthLens Security Architecture

TruthLens implements defense-in-depth across authentication, web forms, URL fetching, and database access:

1. **Password Hashing (`truthlens/security/hashing.py`):**
   - Uses Werkzeug PBKDF2-SHA256 (`pbkdf2:sha256:600000`) with 16-byte random salts.
   - Repeated failed logins trigger account lockout after 5 failed attempts.
2. **CSRF Protection:**
   - Enforced on all HTML forms via Flask-WTF `CSRFProtect`.
   - Session cookies configured with `HttpOnly=True` and `SameSite=Lax`.
3. **SSRF Protection (`truthlens/security/url_guard.py` & `truthlens/news/extractor.py`):**
   - Strict `http`/`https` scheme allowlist and port restriction (`80, 443, 8080, 8443`).
   - Rejects embedded URL credentials (`user:pass@host`).
   - Resolves DNS and blocks loopback, private RFC1918, link-local (`169.254.169.254`), multicast, reserved, and IPv4-mapped IPv6 internal addresses.
   - Re-validates every HTTP redirect hop manually (`allow_redirects=False`) and caps response size (`2 MiB` default).
4. **XSS & Upload Prevention (`truthlens/security/sanitizer.py`):**
   - Strips `<script>`, `<style>`, `<iframe>`, `<object>`, `<embed>` blocks and escapes HTML entities.
   - Sanitizes filenames and validates upload extensions against an allowlist.
5. **SQL Injection Prevention:**
   - All queries use SQLAlchemy 2.0 parameterized statements and ORM expressions.
6. **Rate Limiting & RBAC (`truthlens/security/rate_limiter.py`, `truthlens/security/rbac.py`):**
   - Thread-safe sliding-window per-IP rate limiting.
   - Granular permission checks (`@permission_required`) enforced on every sensitive route and API endpoint.
7. **Audit Logging:**
   - Security events (registrations, logins, failures, role changes, rule edits, backups) are recorded in `audit_logs`.
