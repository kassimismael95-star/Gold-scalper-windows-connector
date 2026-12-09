# Gold Scalper WEB diagnostics patch

This patch is for the **Flask WEB API service** deployed on Render, not the BOT service and not the Cloudflare Pages frontend deployment itself.

## Replacement files

Copy these files into the WEB API repository, preserving the paths:

- `app.py` — replace the WEB Flask entry point.
- `web_bot_bridge.py` — replace the WEB-to-BOT bridge module.
- `src/lib/api.ts` — replace the frontend API client in the Cloudflare Pages source repository.

Do not replace the BOT engine or Windows connector with these files.

## Render WEB service

Use this start command so Gunicorn access and application diagnostics are emitted to Render logs:

```sh
gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --threads 4 --access-logfile - --error-logfile - --capture-output --log-level info
```

The latest `app.py` in the supplied `GOLD-SCALPER-main (5).zip` uses PostgreSQL. Its required server-side settings include:

- `DATABASE_URL` — PostgreSQL connection string.
- `WEB_JWT_SECRET` — random secret, at least 32 characters.
- `WEB_SHARED_SECRET` — same value as the BOT's server-side `WEB_SHARED_SECRET`.
- `BOT_API_URL` — HTTPS URL of the BOT service.
- `CORS_ORIGINS` — exact browser origin(s), comma-separated. Include scheme and hostname, with no path; e.g. `https://your-pages-domain.example`.

Do not paste secret values into chat or put server secrets in any `VITE_*` variable.

## Cloudflare Pages frontend

Set this public build variable to the WEB API origin (not the BOT origin):

`VITE_API_BASE_URL=https://gold-scalper-ymvb.onrender.com`

Then rebuild and redeploy the Cloudflare Pages site. The revised API client now reads this variable; if it is blank, it falls back to the current WEB Render URL.

## What the new logs mean

After deployment, every request reaching Flask should emit:

- `WEB_HTTP_IN` — request reached the WEB service, including OPTIONS preflight requests.
- `WEB_HTTP_OUT` — Flask response status and elapsed time.
- `WEB_BRIDGE_REJECTED` — a handled WEB-to-BOT failure with status/reason.
- `WEB_BRIDGE_UNEXPECTED_FAILURE` — an unexpected bridge exception with traceback in Render logs.

The browser API client also writes safe diagnostics to its developer console. These logs intentionally exclude passwords, request bodies, JWTs, cookies, and authorization headers.

If tapping Sign in produces no `WEB_HTTP_IN` entry after this patch is deployed, the browser is not reaching this Flask service. Check the browser console's `[GoldScalper WEB API]` entry and its `apiBase` value; it will show which API host the frontend bundle is using. If `WEB_HTTP_IN` appears for `OPTIONS` but not `POST`, inspect the matching `WEB_HTTP_OUT` CORS response and make sure `CORS_ORIGINS` contains the exact frontend origin.

## Verification boundary

Python syntax compilation is checked for these replacements. This patch does not prove the deployed Cloudflare build, Render environment variables, PostgreSQL connection, BOT bridge, Windows connector, or MT5 execution. After deploying, test sign-in and account actions with a demo account first.
