# IMRAN IDM — activation system kit

This includes a dark public download website at `/`, a password-protected administrative workflow at `/admin`, an activation API and database, and a source integration for the branded Windows desktop program. **No installer, real license keys, deployed website or payment integration are included.** The server must run continuously at its own HTTPS address. Do not put an admin password, server secret, database or customer information in GitHub or the desktop binary.

## Run the server locally (Windows PowerShell)

Install Python 3.11+ and open a terminal in this folder:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:IMRAN_ADMIN_PASSWORD = Read-Host 'Choose a unique, long admin password (16+ characters)'
$env:IMRAN_SERVER_SECRET = .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(48))"
$env:IMRAN_LOCAL_DEV = '1'
$env:IMRAN_ALLOW_SHORT_KEYS = '1'
.\.venv\Scripts\python.exe server.py
```

Open http://127.0.0.1:8000/admin in your browser and enter the admin password you chose. Generate keys with the expiry date (23:59:59 UTC) and optional order/customer reference. Copy the full key immediately: the database stores a keyed hash rather than recoverable plaintext. The shortened `IMRAN-IDM-XXXX` format requested is enabled in local demonstration mode above. Use the stronger `IMRAN-IDM-XXXX-XXXX-XXXX-XXXX` option when selling. The four-character format has only about a million possible values and is unsuitable for production activation. Leave `IMRAN_ALLOW_SHORT_KEYS` unset in production. Save your randomly generated server secret securely and reuse the exact same secret and database each time you restart. Losing the secret invalidates the existing hashed keys and tokens.

For deployment use persistent private storage (`IMRAN_DB`), an HTTPS reverse proxy, secure session cookies (do **not** set `IMRAN_LOCAL_DEV`), network/firewall controls and trusted proxy-aware edge rate limiting, backup/restore, logging without customer keys, and a strong administrator password. The built-in rate limiter is process-local; run one worker or use a shared rate limiter before scaling. The sample uses a local bind, excludes forwarded headers, and will see a proxy as one client unless a deployment is designed to handle trusted forwarding. No payment integration or automatic purchase fulfillment is implemented. Do not expose the demo configuration or test credentials to the internet. This is a starter service, not an independently security-audited commerce system.

## Activation flow

1. Admin generates a unique random key with an expiry date. The full key is shown once.
2. The configured official Windows build opens with an activation screen if there is no verified token.
3. Key validation goes to `POST /api/activate`; a valid key produces a random bearer token and authoritative expiry/server time. The desktop stores the **token**, not the key, in its private app profile.
4. At startup and approximately every 30 seconds, `POST /api/validate` verifies the stored token. While verified and unexpired, the main application and download-start guards accept it without requiring the user to enter the key again.
5. Expired and revoked keys fail validation. New download starts are blocked by the prepared source hooks, and the next UI pass displays the activation screen. Already running transfers may continue; this scaffold does not force-cancel transfers mid-file. A network failure prompts for reconnection rather than a new key, with a short (120-second) verification lease.
6. Admin revokes a key to invalidate all tokens issued for it. No device limits or hardware binding are implemented. The same key may be activated on multiple machines until revoked/expired. If sharing is a concern, use strong keys and design a customer-account entitlement system for separately provided services.

## Integrate the Windows application

This targets the original GPL-3.0-or-later Mister Download Manager **v0.6.1** with the prior IMRAN IDM complete color/branding kit applied to a full source checkout. It does NOT patch a prebuilt EXE. The original source, Rust toolchain, and Windows build tools must be available.

```powershell
# First use the branding kit's -ApplyOnly mode or apply_branding.py to fresh v0.6.1.
python .\desktop\apply_activation.py C:\path\to\branded-source --dry-run
python .\desktop\apply_activation.py C:\path\to\branded-source
$env:IMRAN_ACTIVATION_URL = 'https://your-real-activation-domain.example'
# Keep this environment variable for the Cargo/installer build, using your real HTTPS URL.
# From the branded source directory use its normal Windows installer build script.
```

The patch adds a Rust module using the existing egui UI framework, reqwest and Tokio. It adds checks at UI/tick and six known download-start functions, plus CLI download and headless startup checks. The module is enabled for Windows builds, not ordinary upstream test/offscreen builds. It requires HTTPS except localhost in debug mode. The normal user interface is unchanged after activation. For test integrations, verify first-launch prompt, valid/invalid key, relaunch, in-app/download start, queue, browser extension/IPC, expiration during a running download, revoked key, offline behavior, shutdown, CLI/headless, and all operating modes before distribution. The full Windows source was not compiled in this environment; the patch anchors were checked against v0.6.1 and the transformer tested on a fixture. Other direct engine, helper, or remote paths and existing transfers have not been independently proven gated. Do not advertise a released or secure Windows build until you have tested the real installer end to end.

## GPL and selling

The activation service can be used to manage separately sold official distribution and support entitlements. Anyone receiving the GPL-covered binary must be able to receive the complete corresponding modified source, including the activation module and build scripts, under the existing GPL-3.0-or-later conditions. Recipients retain their GPL rights to run, inspect, modify and redistribute the covered program; the activation check is part of the modifiable client code and is not an unremovable lock or a license restriction on those rights. Consider using the key for separate paid services instead of blocking core GPL functionality, and seek qualified legal advice before launch. The original project and copyright notices must be retained: https://github.com/anefzaoui/misterdownloadmanager. Do not imply affiliation with commercial Internet Download Manager. No actual payment is collected by this kit.

## Tests

Install a compatible HTTP test client (httpx or httpx2) and run `python test_server.py`. This verifies login, authorization and CSRF, short/strong generation, rejection of past expiry, automatic saved-token validation, revocation and database persistence. The admin interface and installer are not visually verified or built in this environment.

## Website prices and customer contact

Sign in at `/admin` and open **Website pricing**. Create up to six configurable plans, enter a name, validity in days, and an amount in PKR. Leave a price empty to hide that plan. Save to publish the updated prices. Prices are persisted in the same SQLite database as the activation system; no sample prices are published. The website shows converted estimates in currencies provided by ExchangeRate-API. The server fetches a PKR-based snapshot once per day (cached on the persistent volume), and sends only converted product amounts to visitors. If rates cannot be retrieved, base-currency pricing remains available. The website attributes the rate provider and displays the last rate date.

Telegram: @dockworldwide. WhatsApp: +92 311 4257759. Visitors contact the owner to purchase; payments are not processed automatically. Price plans and activation keys are separate: set a purchased license's actual expiry date when generating its key in the admin panel.

The home page uses a cached, compressed WebP logo and icon, a small deferred storefront script, and gzip responses. A release remains unavailable until actual public EXE and corresponding source links are configured. Deployment requires internet connectivity for currency estimates, HTTPS, and persistent storage.

## Vercel + Neon/Postgres deployment

The root `app.py` exports the FastAPI application for Vercel. `vercel.json` includes the public assets and security headers. In the Vercel dashboard import this GitHub repository, select FastAPI (automatic detection), and connect an external Neon/Postgres database from Marketplace. Scope the database credentials and secrets to the production environment. The application **requires** a durable PostgreSQL URL on Vercel; no license, prices, sessions or rate-limit state is stored on ephemeral function files.

Set these sensitive environment variables in the Vercel project, not in Git:

- `DATABASE_URL` (Neon pooled PostgreSQL connection string; TLS required by Neon), or `POSTGRES_URL`.
- `IMRAN_ADMIN_PASSWORD` (at least 16 characters; use a unique long random password).
- `IMRAN_SERVER_SECRET` (at least 32 random characters; retain it securely, because changing it invalidates existing keys/session tokens).
- `IMRAN_ALLOW_SHORT_KEYS=0` (recommended; allow short keys only with explicit awareness of their weakness).

The first application startup creates tables in the new database. Database-backed rate limits work across function instances; a single shared refresh lease coalesces currency fetches. The app checks the database at `/health`. Verify public home, admin auth/CSRF, key issuance, activation, expiry and revocation, and persisted pricing against the real Postgres service before releasing the desktop installer. No existing live database has been migrated. The SQLite mode remains available on a local or persistent-volume host.

A commercial sales site should use a Vercel plan permitting commercial use, and storage usage can be separately billed. Do not expose environment secrets or visitor data. The public release URLs still require both a verified installer and its matching source.

## Netlify deployment (recommended branch: `netlify`)

Netlify uses the same optimized public site and admin page, with a JavaScript Functions backend and a durable Netlify Database (Postgres). It does not depend on the Vercel Python entrypoint or Railway. The `netlify.toml` publishes only `public/`, maps `/admin` to the sign-in page, and configures response headers. The function serves `/health` and every existing `/api/*` route. The SQL migration creates activation, admin session, storefront, FX cache and rate-limit tables; no example keys or prices are seeded.

1. Import this private GitHub repository into Netlify, using the `netlify` branch as the production branch. Use the repository root, not `public/` as base directory. Netlify installs the pinned `@netlify/database` dependency, provisions a database on a supported credit-based plan, and runs migrations on deployment. Check Data & Storage → Database for success.
2. In Netlify project environment variables, set `IMRAN_ADMIN_PASSWORD` (unique password of at least 16 characters), `IMRAN_SERVER_SECRET` (stable random secret of at least 32 characters), and `IMRAN_ALLOW_SHORT_KEYS=0`. Set them only for the Functions runtime, production context. Never commit or display credentials. Retain the signing secret: changing it invalidates issued license keys and cached activation tokens.
3. Deploy, verify the public HTTPS `/health` result is `{"status":"ok","service":"IMRAN-IDM-activation"}`, test sign-in, price persistence, key generation, activation, expiry and revocation against the actual database before building the Windows final EXE.
4. The Windows build uses the Netlify project's public origin as the activation URL. After the build succeeds, supply real public EXE and corresponding GPL source URLs in the website release config. A private GitHub release is not a public customer download.

The Netlify Functions implementation is tested locally using the same schema with SQLite as a test adapter (five integration-style test cases; no production database used). `npm test && npm run build` runs the tests and syntax checks. The actual Netlify database provisioning and PostgreSQL runtime have not been verified until the project deploys. Netlify Free plan permits commercial use within the plan's credit allowance; the database uses shared credits and exceeding limits can pause the service. Check the actual account's plan before enabling customers.

