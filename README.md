# Domain Ledger

A self-hosted domain renewal tracker. Add domains, set their expiry and renewal price, update those details whenever they change, and receive reminders by email, Telegram, or both.

## Run locally

```sh
cp .env.example .env
# Edit .env and set APP_PASSWORD to a unique, long passphrase.
npm install
npm start
```

Requires Node.js 20.12 or newer. Open [http://127.0.0.1:3000](http://127.0.0.1:3000), then sign in with the username and password from `.env`. The server refuses to start without an `APP_PASSWORD` of at least 8 characters. It binds to loopback by default; set `HOST=0.0.0.0` only when running behind an HTTPS reverse proxy. Set `PORT` to change the listening port.

## Run with Docker Compose

Requires Docker Engine and the Docker Compose plugin. The Compose setup builds the app image, runs it as the unprivileged `node` user, and keeps the SQLite database in a persistent named volume.

```sh
cp .env.example .env
# Edit .env and replace APP_PASSWORD with a unique, long passphrase.
docker compose up -d --build
```

Open [http://127.0.0.1:3000](http://127.0.0.1:3000) and sign in with the credentials from `.env`. Compose publishes the app on the host's loopback interface only, so it is not directly reachable from the public internet. For a public deployment, put it behind an HTTPS reverse proxy and keep the app port private. To use a different local port, change `PORT` in `.env`.

Useful commands:

```sh
docker compose logs -f app  # view logs
docker compose restart app  # restart the app
docker compose down         # stop containers; keep the database volume
```

The database persists in the `domain-ledger-data` Docker volume mounted at `/app/data`. Back up using the app's **Backups** page, or stop the service before copying the volume/database files. **Do not run `docker compose down -v` unless you intend to delete the database volume and all stored app data.** The `.dockerignore` file prevents local credentials, database files, Git history, and dependencies from being copied into the image.

To move an existing installation into Docker, create a full backup in the existing app, start the Compose app, then sign in and restore that backup from **Backups**. The backup contains credentials and password hashes, so transfer and store it securely.

## Accounts, roles, and groups

Configure `APP_USERNAME` and `APP_PASSWORD` as the initial admin credentials through deployment environment variables (or the ignored local `.env` file). User accounts and scrypt password hashes are stored in the SQLite database `data/tracker.db`; after the first startup, use the account settings page to change the admin password and create additional accounts. Login uses an HTTP-only SameSite session cookie, an eight-hour in-memory session, request-origin checks, and per-IP login rate limiting. Sessions end when the server restarts. Do not commit `.env` or `data/tracker.db`.

There are just two account roles, plus per-group access for regular users:

- **Admin** — full control: manages every domain (including unassigned ones), all user accounts and roles, groups, notification settings, exchange-rate refresh, and full backups/restore. The bootstrap account from `APP_USERNAME`/`APP_PASSWORD` starts as admin, and additional admins can be created from Manage users. The last enabled admin cannot be demoted, disabled, or removed.
- **User** — access is scoped by groups. In each group a user is either a **manager** (can add, edit, and remove domains assigned to groups they manage) or a **member** (can view domains assigned to their groups but cannot change them). Users cannot manage accounts, groups, or notification settings.

Only an admin assigns group memberships and assigns domains to groups. Domains without group assignments are visible only to admins. Existing domain data is preserved when upgrading; older domains remain unassigned until an admin gives groups access.

For an online deployment, terminate HTTPS at a trusted reverse proxy and forward the original `Host` and `X-Forwarded-Proto` headers. Configure the environment variables through the hosting provider's secret settings, not in source control. The local SQLite store is suitable for a single instance with persistent disk; do not run multiple replicas against the same database file. Back up `data/tracker.db` (including its `-wal`/`-shm` sidecar files while the server is stopped, or use the in-app backup).

## GitHub Pages

GitHub Pages publishes a static project information page at [garfieldwtf.github.io/domainledger](https://garfieldwtf.github.io/domainledger/); it does not run the Node app, API, authentication, persistent data, or scheduled notifications. Deploy the app itself on a Node-capable host. The Pages workflow publishes `docs/` after a push to `main`.

## Notifications

Open **Notification settings** to choose any combination of 30, 15, 10, 5, 3, 1, and 0 days before expiry. Add a 3-letter currency code and configure an SMTP server, a Telegram bot token and chat ID, or both. The test buttons save the entered settings and send a test notification.

You can also add an optional second display currency — for example display currency `USD`, second currency `MYR`. The latest exchange rate is fetched automatically from the internet (open.er-api.com, with Frankfurter as fallback), refreshed on startup, hourly, and on demand via **Refresh latest rate** in Notification settings; the rate and its update time/source are stored with your settings. Stored prices remain in the display currency; converted amounts such as `$10.00 (≈ MYR 41.35)` are shown in the renewal budget, calendar, forecast, domain table, renewal history, and email/Telegram reminders. Typing a value in the Exchange rate field overrides the live rate manually until you refresh or clear it. Rates are stored to 6 decimal places. Notification settings also offers five dashboard themes (Amber, Ocean, Forest, Slate, Rose); the choice is saved with your settings and applied instantly.

The app checks for due reminders at startup and hourly. Each successful channel/domain/expiry/day reminder is sent once. A notification includes the domain, expiry date, and renewal price. Failed attempts appear in the recent activity data returned by `/api/state` and are retried on a later check.

For Telegram, create a bot with BotFather and obtain the target chat ID. The bot must be able to message that chat. For email, use an SMTP provider's host, port, TLS mode, username, and app password as applicable.

## Domain management

Each domain can also store its registrar (pick from the common-registrar list or type your own), renewal link, auto-renew status, and responsible contact. When you pick a known registrar and leave the renewal URL blank, it is filled in automatically with that registrar's domain-management page, and the registrar name in the table links straight to it (you can still override the URL with your own). Auto-renew is only a tag for your own tracking — Domain Ledger never instructs a registrar to renew anything; enable auto-renew at the registrar itself and record the status here. Use **Record renewal** after a renewal to update the current expiry and price while adding an entry to that domain's renewal history; ordinary edits do not create renewal-history entries.

Optionally, add registrar API credentials under **Notification settings → Registrar API** (Porkbun API key + secret, Spaceship API key + secret, InternetBS API key + password, Namecheap API user + key + whitelisted client IP, or a Cloudflare API token + account ID). Keys are stored only on this server and are never sent back to the browser. With credentials saved, each domain row gains a **Check via API** button that fetches the domain's expiry date, auto-renew status, and current renewal price from the registrar; the result is shown separately and only replaces the saved values when you click **Apply API result**, the same way RDAP/WHOIS detection works. Domains at other registrars keep using the RDAP/WHOIS **Check expiry** button.

Where the registrar's API supports it, rows also offer **Auto-renew on/off** (Porkbun and Spaceship) to enable or disable auto-renew at the registrar itself, and **Renew via API** (Porkbun, Spaceship, Namecheap, InternetBS) to renew the domain for 1–10 years charged to your registrar account balance; the renewal is recorded in the domain's renewal history. Namecheap, InternetBS, and Cloudflare do not expose an auto-renew toggle in their APIs, and Cloudflare's API does not support renewals or pricing yet — those actions return a clear message instead of failing silently.

Reminder days and channels can be overridden per domain, or inherited from the global settings. Per-domain channel choices still use the global email and Telegram destinations. The domain list supports search, group/expiry/auto-renew/SSL filters, sorting, and bulk auto-renew or registrar updates.

Use CSV export for a spreadsheet-friendly copy of the domains you can access. CSV import requires `name`, `expiryDate`, and `price` columns; other supported columns are `notes`, `registrar`, `renewalUrl`, `autoRenew`, `responsible`, `groupIds`, `reminderDays`, `notificationChannels`, `sslMonitoringEnabled`, and `registrationExpiryMonitoringEnabled`. Separate multiple group IDs, reminder days, or channels with `|`. Import merges new domains, skips duplicates, and reports invalid rows. Group managers may assign imported domains only to groups they manage.

SSL certificate checks are off by default for every domain. Enable the option on a domain to check its certificate expiry daily and send alerts using that domain's reminder days and channels. Checks use port 443 only, reject domains resolving to any non-public IP address, and pin the TLS connection to the resolved public address.

Registration expiry checks are also opt-in per domain. When enabled, the server tries the authoritative RDAP service listed in IANA's bootstrap registry first; `.us` uses `https://rdap.nic.us/` because it is not listed there. If RDAP is unavailable or has no usable expiry date, the server asks IANA's WHOIS service for the TLD's WHOIS server, then sends the domain query to that server over unencrypted TCP port 43. The Node.js host must allow outbound connections on port 43 for this fallback. WHOIS response formats vary, and some registries do not publish expiry dates, so no automatic checker can guarantee support for every extension. Checks run once per day; **Check expiry** runs one immediately. The detected date and source are shown separately and never silently replace your saved expiry; use **Apply detected date** after confirming it. These external lookups disclose the TLD to IANA and the domain name to the registry service.

The activity log records recent domain, renewal, user, group, and settings changes. Users see domain events only for domains they can access; account/group administration events are admin-only.

The overview includes a 90-day renewal calendar and a 12-month renewal-cost forecast. Domains have a renewal workflow status (`planned`, `awaiting approval`, `renewed`, or `missed`) and can store invoice links. Renewal records can also store invoice and receipt links.

Notification reminders can be acknowledged or snoozed from a domain row. Reminders paused through snoozing are skipped until the snooze date. A generic JSON webhook is also available in notification settings for Slack, Discord, or custom integrations.

Each account can opt into TOTP two-factor authentication from account settings. Add the displayed setup secret to an authenticator app, verify the first code, and future sign-ins will require a 6-digit code.

Admins can download or restore a full backup from **Backups**. A backup contains all app data, including notification credentials and password hashes; protect it like a secret. Restore replaces the current data and requires the currently signed-in admin account to exist in the backup.

## Data and deployment

The app uses a SQLite database (`data/tracker.db`, via `better-sqlite3` in WAL mode). Notification credentials, user accounts, group assignments, domain data, renewal history, and audit entries are stored there; restrict access to the server and its `data/` directory. The store is intended for one Node.js instance with persistent disk, not multiple replicas sharing the same file. Back up `data/tracker.db` or use the admin backup feature (JSON export/import) to preserve your data. On first start, a legacy `data/tracker.json` file is automatically migrated into SQLite and left in place as a fallback.

## Tests

```sh
npm test
```
