# Crown and Grove Hub

Company-side control plane for the Lorraine Traders POS ecosystem. The web
service is deployed on Render (Node Web Service), and the hub database is
Supabase PostgreSQL connected through the IPv4 Supavisor session pooler
(`DATABASE_URL`). The shop PCs and Android APKs make **outbound-only HTTPS**
requests; no shop needs an open inbound port or a Cloudflare tunnel.

### Database connection (Supabase)

Use the Supabase **Session pooler** connection string, not the direct
`db.<project-ref>.supabase.co` host (that host is IPv6-only and fails from
networks without global IPv6, including many local machines and Render):

```
postgresql://postgres.<project-ref>:<url-encoded-db-password>@aws-0-<region>.pooler.supabase.com:5432/postgres
```

The hub creates its `public.hub_kv` table on first boot. SSL is required.

## Authority

| Role | What they can do |
|---|---|
| **Crown and Grove** (company ID + password) | Register Install IDs, activate / renew to a chosen expiry date / suspend / revoke, pair or revoke APKs, publish signed updates, view roll-up reports and audit log |
| **Lorraine Traders owner** | Staff assignment and per-shop permissions, switch between the two shops, view reports, approve maintenance |
| **Staff** | Only the actions allowed in their assigned shop(s) |

The shop owner cannot self-activate or renew. `POST /api/license/activate` on
the POS always returns 403. Every entitlement token is signed with the Crown
and Grove Ed25519 private key and bound to one shop's Install ID.

## First-time setup

1. On the company machine run `node company-keygen.js` once. Keep
   `company-private.key.json` secret; put `company-public.key.json` with the POS
   installs. Never commit the private key.
2. Set `DATABASE_URL`, `COMPANY_USER_ID`, `COMPANY_EMAIL`, `COMPANY_PASSWORD`
   and `COMPANY_PRIVATE_KEY` in Render's environment variables. Optionally set
   `COMPANY_RESET_MAIL_PASSWORD` (Gmail App Password for `COMPANY_EMAIL`) to
   enable the *Forgot password?* emailed 6-digit code flow.
3. Open the hub URL: sign in with the company ID or email + password
   (no TOTP/MFA). If the password is lost, use *Forgot password?* when email
   reset is configured, or change `COMPANY_PASSWORD` in Render.

## Remote activation deployment

1. Shop PC prints its Install ID (`Licence This PC.bat`, or `GET /api/license`).
2. Crown and Grove registers that Install ID in the hub under its branch.
   Registration returns the device's `hub_token`, deployed to the shop remotely
   by the company maintenance agent in `cloud-config.json` beside `server.js`
   (or via `POS_HUB_URL` / `POS_HUB_TOKEN`).
3. Company picks an expiry date beside the shop and clicks **Activate to date**
   (or calls `POST /api/company/shops/:installId/activate` with
   `{ "valid_until": "YYYY-MM-DD" }`, or `{ "days": 30 }` for the old rolling
   period). A plain date is valid through 23:59:59 UTC that day and must be in
   the future. **Renew to date** uses the same date field and
   `POST /api/company/shops/:installId/renew`. The hub signs a command bound
   to that Install ID.
4. The shop PC and paired APK poll `GET /api/pos/commands` every 45 seconds,
   verify the Crown and Grove signature, apply the entitlement, and send back
   an acknowledgement. A signed token can also be pushed to
   `POS_ACTIVATION_FILE` for offline/remote deployment, where the POS applies it
   without any user input.
5. Offline grace: 3 days after expiry so a power cut or broken internet does not
   stop the till. Suspension and revocation take effect on next poll.

## Roll-up ledger

The local POS appends `sale`, `expense`, `expense_void`, `salary` and
`salary_void` events to `sync_outbox` and pushes them to `POST /api/pos/sync`.
Branch names appear in the hub dashboard with sales, cash, M-Pesa, expenses,
salaries and profit. Products, prices, stock, staff lists and customer details
never leave a branch.

## Endpoints

| Endpoint | Auth | Purpose |
|---|---|---|
| `POST /api/company/setup` | company ID or email + password | Verify credentials / setup info |
| `POST /api/company/login` | ID or email + password | Company session |
| `POST /api/company/forgot-password` | public | Email a 6-digit reset code to `COMPANY_EMAIL` |
| `POST /api/company/reset-password` | 6-digit code + new password | Redeem code and update company password |
| `GET/POST /api/company/shops` | company | Shop registry |
| `POST /api/company/shops/:id/{activate,renew,suspend,revoke,pairapk}` | company | Sign and queue command (`activate`/`renew` accept `valid_until` date or `days`) |
| `GET /api/company/ledger` | company | Roll-up by branch |
| `GET /api/company/audit` | company | Audit log |
| `POST /api/company/updates` | company | Publish signed update manifest |
| `GET /api/pos/commands` | device token | Outbound command poll |
| `POST /api/pos/commands/ack` | device token | Acknowledge commands, report status |
| `POST /api/pos/sync` | device token | Push roll-up events |
| `GET /api/pos/shops` | device token | Branch identity only (no Install IDs or LAN URLs) |
| `POST /api/pos/switch-ticket` | device token | Issue single-use switch ticket; returns target URL at switch time |
| `POST /api/pos/switch-ticket/redeem` | device token | Redeem switch ticket on target shop |
| `GET /api/pos/updates` | device token | Check signed updates |
