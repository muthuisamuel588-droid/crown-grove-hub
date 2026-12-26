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
| **Crown and Grove** (company ID + TOTP MFA) | Register Install IDs, activate / renew (30 days) / suspend / revoke, pair or revoke APKs, publish signed updates, view roll-up reports and audit log |
| **Lorraine Traders owner** | Staff assignment and per-shop permissions, switch between the two shops, view reports, approve maintenance |
| **Staff** | Only the actions allowed in their assigned shop(s) |

The shop owner cannot self-activate or renew. `POST /api/license/activate` on
the POS always returns 403. Every entitlement token is signed with the Crown
and Grove Ed25519 private key and bound to one shop's Install ID.

## First-time setup

1. On the company machine run `node company-keygen.js` once. Keep
   `company-private.key.json` secret; put `company-public.key.json` with the POS
   installs. Never commit the private key.
2. Get the MFA enrolment URI by calling `POST /api/company/setup` with your
   company ID and password (or generate one with
   `node -e "console.log(require('./hub/company-auth').generateTotpSecret())"`) and
   enrol it in an authenticator app. This endpoint is password-protected so the
   TOTP secret is never exposed publicly.
3. Set `COMPANY_USER_ID`, `COMPANY_PASSWORD`, `COMPANY_TOTP_SECRET` and
   `COMPANY_PRIVATE_KEY` in Render's environment variables.
4. Open the hub URL: company ID + password + 6-digit MFA code.

## Remote activation deployment

1. Shop PC prints its Install ID (`Licence This PC.bat`, or `GET /api/license`).
2. Crown and Grove registers that Install ID in the hub under its branch.
   Registration returns the device's `hub_token`, deployed to the shop remotely
   by the company maintenance agent in `cloud-config.json` beside `server.js`
   (or via `POS_HUB_URL` / `POS_HUB_TOKEN`).
3. Company clicks **Activate 30d** (or calls
   `POST /api/company/shops/:installId/activate`). The hub signs a command bound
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
| `POST /api/company/setup` | company ID + password | MFA enrolment URI |
| `POST /api/company/login` | ID + password + TOTP | Company session |
| `GET/POST /api/company/shops` | company | Shop registry |
| `POST /api/company/shops/:id/{activate,renew,suspend,revoke,pairapk}` | company | Sign and queue command |
| `GET /api/company/ledger` | company | Roll-up by branch |
| `GET /api/company/audit` | company | Audit log |
| `POST /api/company/updates` | company | Publish signed update manifest |
| `GET /api/pos/commands` | device token | Outbound command poll |
| `POST /api/pos/commands/ack` | device token | Acknowledge commands, report status |
| `POST /api/pos/sync` | device token | Push roll-up events |
| `GET /api/pos/updates` | device token | Check signed updates |
