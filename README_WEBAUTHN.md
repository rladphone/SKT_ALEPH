# SKT_ALEPH WebAuthn Passkey Server

This branch adds a Node.js WebAuthn API and a private portfolio page.

## Files
- `server.js`: registration, authentication, credential management, and private-data API
- `private.html`: browser UI using `@simplewebauthn/browser`
- `package.json`: server dependencies

## Render Web Service settings
- Branch: `task8-webauthn`
- Runtime: Node
- Build command: `npm install`
- Start command: `npm start`
- Root directory: leave blank

## Required environment variables
- `DATABASE_URL`: PostgreSQL connection string
- `SESSION_SECRET`: long random secret (at least 32 random bytes)
- `FRONTEND_ORIGIN`: `https://rladphone.github.io`
- `RP_ID`: `rladphone.github.io`
- `RP_NAME`: `Kim Yeju Portfolio`
- `PGSSL`: set to `true` only if the selected PostgreSQL connection requires TLS

The app creates its database tables on startup. Use a persistent PostgreSQL database; do not use in-memory storage for credentials or private content.

## Before deployment
After Render creates the service, replace `https://YOUR-SERVICE.onrender.com` in `private.html` with the actual service URL. Then deploy and test the `/health` endpoint.

## Security notes
- Credential private keys never reach this server. The server stores credential IDs, public keys, counters, and transports.
- Registration and authentication challenges are single-use and stored in the server-side session store.
- Private content is fetched only from an authenticated API endpoint and scoped to the signed-in account.
- The last passkey on an account cannot be deleted.
- This is a learning/demo implementation. Review deployment settings, HTTPS, database access, backups, and browser cookie behavior before using real personal information.
