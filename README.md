# foodshare

A minimal food-donation platform connecting hotels/restaurants (donors) with verified NGOs.
Black / grey / white, monospace, no external UI frameworks.

## Stack
- **Backend:** Node.js + Express, SQLite (`better-sqlite3`, single file DB — zero setup)
- **Auth:** JWT + bcrypt, role-based (`hotel` / `ngo` / `admin`)
- **Frontend:** plain HTML/CSS/JS, no build step

## Run it

```bash
npm install
npm start
```

Open **http://localhost:3000**

- Hotel/NGO signup + login → `/` (`index.html`)
- Hotel dashboard → `/hotel.html`
- NGO dashboard → `/ngo.html`
- Admin verification console → `/admin.html`
  - seeded login: `admin@foodshare.local` / `admin123` — **change this before any real deployment**

The SQLite file (`foodshare.db`) is created automatically on first run in the project root.

## How verification works

Both hotels and NGOs register with an organization name, contact details, and a
registration number (FSSAI/business no. for hotels, NGO registration no. for NGOs).
New accounts start `pending`. An admin reviews pending accounts in the admin console and
marks them `verified` or `rejected`. Only verified hotels can list food, and only
verified NGOs can claim it — this is enforced server-side (`requireVerified` middleware
in `server.js`), not just hidden in the UI.

## Donation lifecycle

```
available → claimed → picked_up
    ↓
 cancelled (hotel-only, while still available)
    ↓
 expired (automatic, once expiry_time passes with no claim)
```

A hotel creates a listing with a food item, quantity, category, a pickup window, and an
expiry time. It appears in the NGO "available" feed. A verified NGO claims it (first
claim wins — the DB enforces `status = 'available'` on claim, so a race just returns a
409 to the loser). The NGO confirms pickup once collected, which locks in the analytics.
Listings past their expiry with no claim are swept to `expired` automatically on the
next read.

## API surface

| Route | Role | Purpose |
|---|---|---|
| `POST /api/auth/register` | — | Create hotel/NGO account (pending) |
| `POST /api/auth/login` | — | Get JWT |
| `GET /api/auth/me` | any | Current user + verification status |
| `POST /api/donations` | hotel (verified) | Create listing |
| `GET /api/donations/mine` | hotel | Own listings |
| `PATCH /api/donations/:id/cancel` | hotel | Cancel own available listing |
| `GET /api/donations/available` | ngo (verified) | Browse open listings |
| `POST /api/donations/:id/claim` | ngo (verified) | Claim a listing |
| `PATCH /api/donations/:id/confirm-pickup` | ngo | Mark claimed listing picked up |
| `GET /api/donations/claimed` | ngo | Own claims |
| `GET /api/admin/pending` | admin | Accounts awaiting verification |
| `GET /api/admin/all` | admin | All donor/NGO accounts |
| `PATCH /api/admin/users/:id/verify` | admin | Approve/reject an account |
| `GET /api/analytics/hotel` | hotel | Own donation totals + by category |
| `GET /api/analytics/ngo` | ngo | Own claim totals |
| `GET /api/analytics/platform` | — | Public totals (shown on landing page) |

## Security

What's actually in place, and what isn't — worth knowing before you demo or deploy this anywhere real:

**Covered:**
- Passwords hashed with bcrypt, never stored or logged in plaintext
- JWT auth, role-checked server-side on every route (`auth('hotel')`, `auth('ngo')`, `auth('admin')`) — the frontend hiding a button is not the security boundary, the middleware is
- Verification status is re-checked against the database on every request, not trusted from the JWT payload — so an admin revoking an account takes effect immediately, even on a token issued minutes ago
- All SQL uses `better-sqlite3` prepared statements (`?` placeholders) — no string-concatenated queries, so standard SQL injection doesn't apply here
- All server-supplied text (food item names, org names, notes, addresses) is HTML-escaped client-side before being inserted into the page — closes stored-XSS, where one hotel or NGO could otherwise plant a `<script>` tag in a field another user views
- Basic rate limiting on `/api/auth/login` and `/api/auth/register` (10 requests/minute/IP) to slow down brute-force and spam signups
- Minimum 8-character password + basic email format check on registration
- Admin accounts can't have their verification status changed through the admin API

**Not covered — needed before this goes anywhere beyond a local demo:**
- **HTTPS.** This runs on plain HTTP. Put it behind a reverse proxy (nginx/Caddy) with TLS, or deploy to a platform that terminates HTTPS for you — otherwise JWTs and passwords travel in the clear.
- **`JWT_SECRET`.** The code falls back to a hardcoded dev value and prints a warning on startup if you haven't set one. Set a long random `JWT_SECRET` environment variable before deploying.
- **No token revocation on logout.** Logging out just deletes the token client-side; the JWT itself stays valid until it expires (7 days). Fine for a hackathon demo, not for anything with real users — would need a token blocklist or short-lived tokens + refresh tokens.
- **No file/photo upload**, so no attack surface there yet — but if you add proof-of-donation photos later, validate file type/size server-side, don't trust the extension.
- **No production process management** (no PM2/systemd config, no crash recovery) — fine for local dev, add before treating this as always-on infrastructure.
- **In-memory rate limiter** resets on restart and doesn't share state across multiple server instances — adequate for a single-instance demo, not for a scaled deployment (use Redis-backed limiting there).
- **No audit log** of who verified/rejected/revoked which account — worth adding if this becomes a real multi-admin tool.

## Notes / next steps if you extend this

- **Geolocation:** pickup addresses are free-text right now. Swapping in lat/lng +
  a distance sort on the NGO "available" feed would be the next highest-leverage addition.
- **Photo proof:** the donation form has no image upload yet — would need multer +
  local disk or S3-style storage.
- **Notifications:** no email/SMS layer. New listings and claims would benefit from one.
- **CO₂ estimate** on the platform analytics uses an indicative 2.5 kg CO₂e avoided per
  kg of food rescued from landfill — flagged as a display estimate, not a verified figure.
