# How the pieces connect

Three separate apps. They share nothing except what is listed here.

| App | Where | Holds | Login |
|---|---|---|---|
| **Hub** (this repo) | collectandcrawl.cloud | Accounts, collection, stars, visits ("My crawls"), **My volunteering** | Email link or passkey, cookie session |
| **Neighborly** | neighborly.help | Public listings only. A person's own log lives in *their browser* | None |
| **Volunteer Journal** | volunteer-journal.fly.dev | The owner's private hours, gifts, receipt photos | One password |

## What goes where

- **Neighborly log** (`/log`): shifts, gifts, receipt photos, plans, help visits stay in the browser (localStorage, IndexedDB). Nothing is sent.
- **Optional hub link**: if a person clicks "Connect Collect & Crawl", Neighborly keeps a site token and sends only:
  - saved groups (`PUT /api/stars/neighborly.help:<id>`)
  - volunteer shifts (`PUT /api/visits/neighborly.help:<id>`, note "Volunteered N h.")
- **Never sent to the hub**: help visits ("Places I went for help"), gifts, receipts, planned shifts.
- **Neighborly server** sees only ZIPs for searches and listing ids for the Plan page refresh (`/api/orgs/lookup`). Never help visits, never coordinates.
- **Hub pages**: Neighborly entries are kept out of My collection and My crawls and shown only at `/volunteering`.
- **Journal -> hub**: the hub admin tab reads totals only, from `JOURNAL_URL/api/summary`, with a separate `JOURNAL_STATUS_TOKEN`. No entries, no photos.
- **Front door** (`/`) never links to Neighborly or the journal. A test enforces it.

## Site tokens (hub)

- Minted by `POST /api/connect` while signed in on the hub. Up to five live tokens per site (one per device), so connecting a second device does not sign out the first; the oldest is dropped past five. Stored hashed.
- A token belongs to **one site** and may only call that site's endpoints (`TOKEN_PATHS` in `api/main.py`):
  - `neighborly.help`: stars, visits, nlog (plans and gifts, no photos; deletes are kept 90 days so other devices drop them), disconnect
  - older crawler sites: stars, visits, prefs, profile, meetups, disconnect
- A token can never reach the account, photos, passkeys, digest, sync, sign-out, or mint more tokens (403).
- Writes and deletes are limited to entries whose `site` matches the token. `neighborly.help` also *reads* only its own entries (`STRICT_READ`). Older crawler sites still read all stars and visits (kept to avoid breaking them; tighten when their clients are checked).
- Lifetime: 90 days for `neighborly.help`, 365 for the older sites (`TOKEN_DAYS`).
- Revoking: a site calls `POST /api/disconnect` (Neighborly's Disconnect does); the signed-in hub can end any site with `DELETE /api/connections/<site>` (My collection > Linked crawlers > Disconnect).
- CORS allows only the sites in `SITES`, with credentials off.

## Secrets (Fly)

- Hub: `NEIGHBORLY_URL`, `JOURNAL_URL`, `JOURNAL_STATUS_TOKEN`, plus mail and admin settings.
- Journal: `JOURNAL_PASSWORD_HASH`, `JOURNAL_SESSION_SECRET`, `JOURNAL_STATUS_TOKEN` (same value as the hub's).
- Rotate the status token by setting it on both apps. Rotate the journal password with `make_hash.py`, then set the new hash.
- Neighborly has no secrets.

## Backups

- Hub DB: volume `hub_data`. Journal: volume `journal_data` (includes receipt photos). Neither is in git. Journal CSV exports do not include photos.
