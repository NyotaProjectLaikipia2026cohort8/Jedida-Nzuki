# NYOTA Laikipia — Participant Registration & Messaging Portal

The public home page is a single-file GitHub Pages frontend. Requests go through a Cloudflare Worker and then to a bound Google Apps Script project connected to a Google Sheet.

## Architecture

1. **GitHub Pages:** index.html — registration, login, participant chat and protected office inbox.
2. **Cloudflare Worker:** worker.js — Origin allowlist, Turnstile Siteverify, IP rate limiting, PIN derivation, HMAC session signing/verification and the only caller of Apps Script.
3. **Google Apps Script:** Code.gs — sheet-backed user records, message threads and audit log. It rejects requests without the private gateway secret.

impact-report.html preserves the programme impact report that was previously the site's home page.

## Deployment checklist

### 1. Create and prepare the Google Sheet

1. Create a dedicated Google Sheet for the portal. Keep it private to programme administrators.
2. Open Extensions → Apps Script.
3. Replace the editor contents with Code.gs from this repository and save.
4. In Apps Script, open Project Settings → Script Properties → Add script property.
5. Add GATEWAY_SECRET with a cryptographically random value of at least 32 bytes (64 hexadecimal characters). Keep it private.
6. In the function selector, choose setupSheets and click Run. Authorize the script. It creates and formats Users, Messages, and Audit_Logs.
7. Confirm the three tabs exist and keep the spreadsheet sharing restricted to the programme office.

### 2. Deploy the Apps Script Web App

1. Choose Deploy → New deployment → Web app.
2. Set Execute as to Me.
3. Set access to Anyone (including anonymous access, if that is the label shown).
4. Deploy and copy the URL ending in /exec.
5. If you later change Code.gs, use Deploy → Manage deployments → Edit → New version → Deploy. The /exec URL normally remains the same.
6. Do not put the gateway secret in the browser or in this repository.

The Apps Script endpoint is intentionally public at the transport layer so the Worker can reach it. The application rejects all requests that do not contain the private GATEWAY_SECRET. The sheet itself remains private.

### 3. Configure Cloudflare Turnstile

1. In Cloudflare, create a Turnstile widget.
2. Add the production hostname nyotaprojectlaikipia2026cohort8.github.io.
3. Add localhost only if you will test locally.
4. Copy the site key for the frontend and the secret key for the Worker.

### 4. Configure and deploy the Cloudflare Worker

Use a current Wrangler CLI (4.x) and sign in:

    npx wrangler login

From this repository directory, use wrangler.toml and worker.js. The Durable Object migration in wrangler.toml creates the per-IP rate-limiter namespace.

Set the following Worker secrets. GATEWAY_SECRET, SESSION_SECRET and PIN_PEPPER must be three different random values. Generate each with openssl rand -hex 32 (run it three separate times). Do not reuse passwords:

    npx wrangler secret put GAS_URL
    npx wrangler secret put GATEWAY_SECRET
    npx wrangler secret put SESSION_SECRET
    npx wrangler secret put PIN_PEPPER
    npx wrangler secret put ADMIN_PIN
    npx wrangler secret put TURNSTILE_SECRET

Values:
- GAS_URL: the deployed Apps Script /exec URL (this is a URL, not a random secret).
- GATEWAY_SECRET: exactly the same random value stored in Apps Script Script Properties.
- SESSION_SECRET: a separate random secret, at least 32 random bytes.
- PIN_PEPPER: another separate random secret, at least 32 random bytes.
- ADMIN_PIN: a long office-only passphrase (at least 12 characters; use a password manager). It is not a participant PIN.
- TURNSTILE_SECRET: the Turnstile secret key.

Deploy:

    npx wrangler deploy

Copy the deployed Worker URL (for example, https://nyota-jedida-portal-api.<your-subdomain>.workers.dev).

### 5. Connect GitHub Pages to the Worker

1. Open index.html.
2. Replace the placeholder API_URL with the actual Worker URL.
3. Replace REPLACE_WITH_TURNSTILE_SITE_KEY in TURNSTILE_SITE_KEY with the public Turnstile site key.
4. Commit the file to the repository's main branch.
5. Wait for GitHub Pages to publish, then hard-refresh the page.

Public portal:
https://nyotaprojectlaikipia2026cohort8.github.io/Jedida-Nzuki/

Office inbox:
https://nyotaprojectlaikipia2026cohort8.github.io/Jedida-Nzuki/?admin=true

The ?admin=true parameter only reveals the office login screen. It does not grant administrator access; the Worker requires the ADMIN_PIN passphrase and issues a short-lived admin session only after successful verification.

## Operational checks before public launch

- Register a test participant with a non-sensitive test PIN.
- Confirm the user appears in Users with a salt and derived hash, never the raw PIN.
- Sign in and send a test message. Confirm it appears in Messages.
- Sign in to the office inbox with the administrator passphrase, open the thread and send a reply.
- Confirm the participant can see the reply after refresh and after the 15-second polling interval.
- Confirm a direct request to the Apps Script /exec URL without gateway_secret is rejected.
- Confirm a non-allowlisted browser Origin is rejected.
- Confirm invalid/expired Turnstile tokens are rejected.
- Confirm rate limits reject excess registrations/messages from a test IP.
- Review Audit_Logs and enable Cloudflare Workers Logs/Traces.
- Publish a privacy notice and retention policy appropriate to the programme before inviting the public.

## Security notes and current boundaries

- Participant PINs are derived in the Worker using PBKDF2-HMAC-SHA-256 (310,000 iterations), a random per-user salt and a Worker-only pepper. The raw PIN is never sent to Apps Script.
- Sessions are HMAC-SHA-256 signed and expire after 8 hours for participants and 2 hours for administrators. They are stored in browser sessionStorage, not persistent local storage.
- Per-IP registration (5/hour), login (10/hour), message (20/hour) and general API (120/hour) windows are enforced in a Durable Object using atomic storage transactions.
- Durable Object counters are authoritative per IP and scope; do not replace them with a KV counter if strict per-IP accounting is required.
- The portal does not implement SMS OTP, PIN recovery, account deletion, email notifications, message attachments or end-to-end encryption. The programme office can read messages in the private Google Sheet.
- The Worker uses browser Origin checks as a browser boundary, not as user authentication. Authentication is provided by signed sessions and server-side role checks.
- Do not collect national ID numbers, financial credentials or unnecessary sensitive personal information in messages. Publish a clear purpose, contact point and retention period.
- Back up the Google Sheet and rotate secrets if any are exposed.
