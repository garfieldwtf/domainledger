# Domain Ledger

**A self-hosted dashboard for tracking domain expirations, renewal costs, registrar details, and SSL certificate dates.**

Domain Ledger helps you keep domain renewals in one place, monitor upcoming expiry dates, and receive reminders before renewals are due.

## Features

- Domain register with expiry dates, renewal prices, registrar links, and renewal history
- 90-day expiry timeline and 12-month renewal-cost forecast
- Email, Telegram, and webhook reminders
- Optional SSL-certificate and registration-expiry checks
- Registrar API integrations for pricing and supported renewal actions
- Multiple users with admin and group-scoped access
- Currency conversion and selectable dashboard themes
- SQLite storage with automatic migration from the legacy JSON store
- Full JSON backup and restore from the admin interface

## Quick start

Requires Docker Engine and Docker Compose.

```sh
mkdir domain-ledger
cd domain-ledger
```

Create a `.env` file:

```dotenv
APP_USERNAME=admin
APP_PASSWORD=replace-this-with-a-unique-password-of-at-least-8-characters
PORT=3000
```

Create `compose.yaml`:

```yaml
services:
  app:
    image: garfieldwtf/domainledger:latest
    restart: unless-stopped
    environment:
      APP_USERNAME: ${APP_USERNAME:-admin}
      APP_PASSWORD: ${APP_PASSWORD:?Set APP_PASSWORD in .env}
      HOST: 0.0.0.0
      PORT: 3000
    ports:
      - "127.0.0.1:${PORT:-3000}:3000"
    volumes:
      - domain-ledger-data:/app/data
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL

volumes:
  domain-ledger-data:
```

Start the app:

```sh
docker compose up -d
```

Open [http://127.0.0.1:3000](http://127.0.0.1:3000) and sign in with the credentials from `.env`. The app creates its initial admin account on first startup.

## Run with `docker run`

```sh
docker volume create domain-ledger-data
docker run -d \
  --name domain-ledger \
  --restart unless-stopped \
  -p 127.0.0.1:3000:3000 \
  -e APP_USERNAME=admin \
  -e APP_PASSWORD='replace-this-with-a-unique-password' \
  -e HOST=0.0.0.0 \
  -e PORT=3000 \
  -v domain-ledger-data:/app/data \
  garfieldwtf/domainledger:latest
```

## Configuration and data

| Setting | Description |
| --- | --- |
| `APP_USERNAME` | Initial administrator username; defaults to `admin`. |
| `APP_PASSWORD` | Required initial administrator password; minimum 8 characters. Use a unique secret. |
| `HOST` | Address inside the container. Keep it at `0.0.0.0` so Docker can reach the app. |
| `PORT` | Port inside the container; defaults to `3000`. |

The database is stored at `/app/data/tracker.db`. Mount a persistent Docker volume at `/app/data` so data survives container replacement. Do not remove the volume when upgrading or restarting. Use the app's **Backups** page for portable backups and restores.

To migrate data from an existing installation, create a full backup in that app, start the container, then restore the backup from **Backups**.

## Security

- The container runs as the unprivileged `node` user.
- The Compose example binds the app to `127.0.0.1`; it is not directly exposed to the public internet.
- For public access, place the app behind an HTTPS reverse proxy. Do not expose the HTTP container port directly to the internet.
- Set a unique, strong `APP_PASSWORD`, enable two-factor authentication, and protect database volumes and backups. Backups contain account hashes and integration credentials.
- Keep the app on persistent storage and back up the data regularly.

## Useful commands

```sh
docker compose logs -f app
docker compose restart app
docker compose down
```

`docker compose down` stops the app but keeps its named volume. Avoid `docker compose down -v` unless you intend to delete the database and all stored data.
