# Domain Ledger

A self-hosted domain renewal tracker. Add domains, set their expiry and renewal price, update those details whenever they change, and receive reminders by email, Telegram, or both.

## Run locally

```sh
cp .env.example .env
# Edit .env and replace APP_PASSWORD with a unique, long passphrase.
npm install
npm start
```

Requires Node.js 20.12 or newer. Open [http://127.0.0.1:3000](http://127.0.0.1:3000), then sign in with the username and password from `.env`. The server refuses to start without an `APP_PASSWORD` of at least 14 characters. It binds to loopback by default; set `HOST=0.0.0.0` only when running behind an HTTPS reverse proxy. Set `PORT` to change the listening port.

## Accounts, roles, and groups

Configure `APP_USERNAME` and `APP_PASSWORD` as the initial main-admin credentials through deployment environment variables (or the ignored local `.env` file). User accounts and scrypt password hashes are stored in `data/tracker.json`; after the first startup, use the account settings page to change the admin password and create additional accounts. Login uses an HTTP-only SameSite session cookie, an eight-hour in-memory session, request-origin checks, and per-IP login rate limiting. Sessions end when the server restarts. Do not commit `.env` or `data/tracker.json`.

The main admin can manage every domain, user, group, and notification setting. Users may belong to multiple groups, with a separate **manager** or **member** role in each:

- **Group managers** can add, edit, and remove domains assigned to groups they manage. They cannot manage accounts, groups, or notification settings.
- **Members** can view domains assigned to their groups but cannot change them.

Only the main admin assigns group memberships and assigns domains to groups. Domains without group assignments are visible only to the main admin. Existing domain data is preserved when upgrading; older domains remain unassigned until the admin gives groups access.

For an online deployment, terminate HTTPS at a trusted reverse proxy and forward the original `Host` and `X-Forwarded-Proto` headers. Configure the environment variables through the hosting provider's secret settings, not in source control. The local JSON store is suitable for a single instance with persistent disk; do not run multiple replicas against the same JSON file. Back up `data/tracker.json`.

## GitHub Pages

GitHub Pages publishes a static project information page at [garfieldwtf.github.io/domainledger](https://garfieldwtf.github.io/domainledger/); it does not run the Node app, API, authentication, persistent data, or scheduled notifications. Deploy the app itself on a Node-capable host. The Pages workflow publishes `docs/` after a push to `main`.

## Notifications

Open **Notification settings** to choose any combination of 30, 15, 10, 5, 3, 1, and 0 days before expiry. Add a 3-letter currency code and configure an SMTP server, a Telegram bot token and chat ID, or both. The test buttons save the entered settings and send a test notification.

The app checks for due reminders at startup and hourly. Each successful channel/domain/expiry/day reminder is sent once. A notification includes the domain, expiry date, and renewal price. Failed attempts appear in the recent activity data returned by `/api/state` and are retried on a later check.

For Telegram, create a bot with BotFather and obtain the target chat ID. The bot must be able to message that chat. For email, use an SMTP provider's host, port, TLS mode, username, and app password as applicable.

## Domain management

Each domain can also store its registrar, renewal link, auto-renew status, and responsible contact. Use **Record renewal** after a renewal to update the current expiry and price while adding an entry to that domain's renewal history; ordinary edits do not create renewal-history entries.

Reminder days and channels can be overridden per domain, or inherited from the global settings. Per-domain channel choices still use the global email and Telegram destinations. The domain list supports search, group/expiry/auto-renew/SSL filters, sorting, and bulk auto-renew or registrar updates.

Use CSV export for a spreadsheet-friendly copy of the domains you can access. CSV import requires `name`, `expiryDate`, and `price` columns; other supported columns are `notes`, `registrar`, `renewalUrl`, `autoRenew`, `responsible`, `groupIds`, `reminderDays`, `notificationChannels`, `sslMonitoringEnabled`, and `registrationExpiryMonitoringEnabled`. Separate multiple group IDs, reminder days, or channels with `|`. Import merges new domains, skips duplicates, and reports invalid rows. Group managers may assign imported domains only to groups they manage.

SSL certificate checks are off by default for every domain. Enable the option on a domain to check its certificate expiry daily and send alerts using that domain's reminder days and channels. Checks use port 443 only, reject domains resolving to any non-public IP address, and pin the TLS connection to the resolved public address.

Registration expiry checks are also opt-in per domain. When enabled, the server tries the authoritative RDAP service listed in IANA's bootstrap registry first; `.us` uses `https://rdap.nic.us/` because it is not listed there. If RDAP is unavailable or has no usable expiry date, the server asks IANA's WHOIS service for the TLD's WHOIS server, then sends the domain query to that server over unencrypted TCP port 43. The Node.js host must allow outbound connections on port 43 for this fallback. WHOIS response formats vary, and some registries do not publish expiry dates, so no automatic checker can guarantee support for every extension. Checks run once per day; **Check expiry** runs one immediately. The detected date and source are shown separately and never silently replace your saved expiry; use **Apply detected date** after confirming it. These external lookups disclose the TLD to IANA and the domain name to the registry service.

The activity log records recent domain, renewal, user, group, and settings changes. Users see domain events only for domains they can access; account/group administration events are admin-only.

Main admins can download or restore a full backup from **Backups**. A backup contains all app data, including notification credentials and password hashes; protect it like a secret. Restore replaces the current data and requires the currently signed-in main admin account to exist in the backup.

## Data and deployment

The app uses a JSON file (`data/tracker.json`), not a SQL database. Notification credentials, user accounts, group assignments, domain data, renewal history, and audit entries are stored there; restrict access to the server and its `data/` directory. The store is intended for one Node.js instance with persistent disk, not multiple replicas sharing the same file. Back up `data/tracker.json` or use the admin backup feature to preserve your data.

## Tests

```sh
npm test
```
