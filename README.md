# LingoBloom — Language Learning Platform

Full-stack language-learning application based on the supplied SRS. The AI tutor has been removed as requested. The project includes a responsive React frontend, Express API, PostgreSQL/Prisma persistence, authentication, lesson learning, exercises, progress, XP, hearts, streaks, daily quests, achievements, weekly leaderboard, spaced repetition, staff content management, admin role management, account data export/deletion, weekly league groups with rank-based tier movement, health checks, and Docker deployment files.

## What is included

- **Learner features:** sign-up/login, language preferences, structured course/skill/lesson path, multiple-choice and typed-answer exercises, optional listening audio and browser speech-recognition practice, immediate feedback, lesson completion, progress history, XP/gems/hearts, daily streak, daily quests, achievements, leaderboard, review queue, profile, browser speech-recognition input, optional listening audio, Google sign-in, and password recovery.
- **Staff features:** instructor/admin protected APIs and UI to create courses, skills, lessons, exercises; administrators can manage instructor/admin roles and view aggregate analytics.
- **Security controls:** bcrypt password hashing, short-lived signed access tokens, opaque refresh tokens stored as hashes and rotated transactionally, logout revocation, role checks on server routes, request validation with Zod, security headers, CORS allow-list, request body limit, rate limits, generic production error messages, unique lesson-completion constraint, and non-negative heart updates.
- **Operations:** PostgreSQL migration, database health check, production Dockerfiles, Nginx reverse-proxy config, non-root API container, health checks, and a test suite for request validation.
- **Privacy endpoints:** `GET /api/me/export` returns an account-data export; `DELETE /api/me` deletes the authenticated account after password confirmation.

## Important production note

This is a production-oriented implementation, but I cannot truthfully certify it as completely production-ready from this environment: dependency installation timed out here, Docker/database integration tests and browser tests could not be run, and a real deployment requires your domain, TLS termination, backups, monitoring, SMTP delivery, Google OAuth credentials if enabling Google sign-in, and a security review. Run all verification steps below before exposing it publicly. Do not use real learner data until those checks pass.

## Local development on Ubuntu 22.04+

Requirements: Node.js 20+, npm, Docker Engine and Docker Compose plugin.

```bash
cp .env.example .env
# Generate each secret separately with: openssl rand -base64 48
# Set JWT_ACCESS_SECRET and JWT_REFRESH_SECRET in .env to the generated values.
docker compose up -d postgres
npm install
npm run db:generate
npm run db:migrate --workspace backend
npm run db:seed
npm run dev
```

Open `http://localhost:5173`. API health: `http://localhost:4000/api/health`.

To create an administrator for the seed course, set `SEED_ADMIN_EMAIL` and `SEED_ADMIN_PASSWORD` (minimum 12 characters) in `.env` before running `npm run db:seed`. The seed process sets the account's admin flag. Never use a public/demo password. In development, password-reset links are printed to the API terminal if SMTP is not configured; production startup requires SMTP settings.

## Account recovery and Google sign-in configuration

- **Password recovery:** configure `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_USER`, `SMTP_PASS`, `EMAIL_FROM`, and `APP_URL`. Reset tokens are random, stored as keyed hashes, expire after 30 minutes, and are one-use. The request endpoint returns the same message whether or not the email exists. In local development only, reset links are written to the API terminal when SMTP is not configured.
- **Google sign-in:** optional. Create an OAuth client in Google Cloud, add the exact `GOOGLE_REDIRECT_URI` (for example `https://learn.example.com/oauth/google/callback`) to its authorized redirect URIs, and set `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and `GOOGLE_REDIRECT_URI`. The frontend stores and verifies the signed OAuth state before submitting the authorization code. If Google credentials are blank, the button reports that the feature is not configured.

## Single-host production deployment

1. Copy `.env.production.example` to `.env` and set strong, unique values for every placeholder. Set `FRONTEND_URL` to the exact public origin (for example `https://learn.example.com`).
2. Put a TLS reverse proxy such as Caddy or a managed load balancer in front of the web container. Terminate HTTPS there; do not expose the API or database directly to the internet. The frontend container binds to `127.0.0.1:8080` by default.
3. Build and start:
   ```bash
   docker compose --env-file .env -f docker-compose.prod.yml up --build -d
   docker compose --env-file .env -f docker-compose.prod.yml ps
   docker compose --env-file .env -f docker-compose.prod.yml logs -f backend
   ```
4. Initialize the starter course and the first admin account once: `docker compose --env-file .env -f docker-compose.prod.yml exec backend node backend/prisma/seed.js`. Set `SEED_ADMIN_EMAIL` and a unique `SEED_ADMIN_PASSWORD` in `.env` before running this command. Do not run the seed command on every restart because it refreshes the bundled starter-course content.
5. Verify `https://your-domain.example/api/health` returns HTTP 200 and the frontend works through HTTPS.
6. Configure automated encrypted database backups, off-host retention, restore drills, log/uptime alerts, host patching, and an incident-response contact before real users join. A local backup helper is included at `scripts/backup-db.sh`; schedule it with cron only after testing it, and copy backups to encrypted off-host storage.

The production compose file keeps PostgreSQL on a private Docker network and publishes only the frontend web port on loopback. The API applies Prisma migrations before starting. Store production secrets in your deployment platform's secret manager where available rather than in a checked-in file.

## Tests and build checks

```bash
npm install
npm test
npm run db:generate
npm run build
```

Before a public launch, also run a full integration test against a disposable PostgreSQL database and test at least: duplicate signup, invalid credentials, refresh-token reuse, logout, access control for learner/instructor/admin, repeated lesson completion, wrong/correct answers, depleted hearts, timezone-boundary streaks, account export/deletion, backup restoration, and concurrent requests. Add load testing and a third-party security review for a real commercial deployment.

## Main endpoints

- `GET /api/health`
- `POST /api/auth/signup`, `POST /api/auth/login`, `POST /api/auth/refresh`, `POST /api/auth/logout`, `POST /api/auth/password-reset/request`, `POST /api/auth/password-reset/confirm`, `GET /api/auth/google/url`, `POST /api/auth/google/callback`
- `GET/PATCH /api/me`, `GET /api/me/export`, `DELETE /api/me`, `GET /api/profile`
- `GET /api/courses`, `GET /api/courses/:id/skills`, `GET /api/lessons/:id`
- `POST /api/exercises/:id/submit`, `POST /api/lessons/:id/complete`
- `GET /api/quests/today`, `GET /api/leagues/my-league`, `GET /api/reviews/due`
- `GET /api/content/courses`, `POST /api/content/courses`, `PATCH/DELETE /api/content/courses/:id`
- `POST /api/content/courses/:courseId/skills`, `PATCH/DELETE /api/content/skills/:skillId`, `POST /api/content/skills/:skillId/lessons`
- `PATCH/DELETE /api/content/lessons/:lessonId`, `POST /api/content/lessons/:lessonId/exercises`, `PATCH/DELETE /api/content/exercises/:exerciseId`, `GET /api/lessons/:lessonId/vocabulary`, `POST /api/content/lessons/:lessonId/vocabulary`, `PATCH/DELETE /api/content/vocabulary/:id`
- `GET /api/admin/users`, `PATCH /api/admin/users/:id/role`, `GET /api/admin/analytics`

Protected API requests use `Authorization: Bearer <accessToken>`.
