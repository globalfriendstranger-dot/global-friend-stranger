# Random Friend BD — Starter Web App

This is the first runnable development scaffold, not a deployed production service.

## Requirements
- Node.js 20+
- A server/hosting account with persistent disk (SQLite file) or adapt the database to managed PostgreSQL.
- SMTP credentials for email OTP.
- Twilio Verify credentials for phone OTP.
- HTTPS in production.

## Run locally
1. Extract the ZIP.
2. Copy `.env.example` to `.env`.
3. Set a random `JWT_SECRET` (at least 32 characters).
4. Set `ADMIN_EMAIL` and a strong `ADMIN_PASSWORD` (do not leave the example value).
5. Configure SMTP and Twilio Verify. Without these credentials OTP delivery will intentionally fail.
6. Run:
   ```bash
   npm install
   npm start
   ```
7. Open `http://localhost:3000`.

## Included in this starter
- Responsive bilingual registration/login interface.
- 18+ self-declaration field; age is not returned in public profile.
- Gender and age hidden from stranger profile payloads.
- Email OTP via SMTP and SMS OTP via Twilio Verify.
- Password hashing, JWT authentication, basic API rate limits and security headers.
- Random chat socket with mutual compatibility and preferred-gender fallback.
- Friend requests, accept/reject, friend list with gender revealed only to accepted friends.
- Block and report endpoints.
- Separate admin role, admin report list, user status controls, basic stats.
- Stranger chat messages are relayed live and are not stored by this starter.
- Friend-message table reserved; full friend messaging UI/API is not yet implemented.

## Important work still required before public launch
- Add production-grade age assurance suitable for an adults-only service; email/phone OTP does not prove age.
- Add CAPTCHA/abuse protection, account recovery, email/phone change verification, session revocation, CSRF strategy if switching to cookies, stronger validation, audit review and security testing.
- Add complete admin UI, friend chat UI/API, notifications, report workflow/status UI, user search, ban expiry/appeals, moderation policy and data-retention controls.
- Fix multi-instance matchmaking with Redis adapter/queue and implement disconnect/reconnect race handling. Current in-memory queue works only on one server process.
- Add country normalization and ensure gender fallback never violates the other user's selected preferences. Current matching requires mutual compatibility.
- Configure a proper privacy policy, terms, support channel and data deletion workflow.
- Integrate AdMob only in the Android app version, subject to Google policies.
- Deploy behind HTTPS and configure backups, monitoring and secure secrets.

## Admin
The initial admin is created on first server startup only if `ADMIN_EMAIL` and a non-placeholder `ADMIN_PASSWORD` are set. Admin APIs are protected by role checks. Build a separate admin frontend before operational use. Never share admin credentials.

## Privacy design note
The admin report endpoint returns only explicitly reported message excerpts, not ordinary private chat history. The reporting UI must make users select the exact message and explain what is shared with moderators.
