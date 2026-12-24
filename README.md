# Wing recruitment
1. Create a free PostgreSQL database (e.g. Neon or Supabase).
2. `npm install`, copy `.env.example` to `.env`, fill it in.
3. `node --env-file=.env server.js` (Node 20.6+).
4. Add wings and questions at /admin.html. Students apply at /.
   Each wing can have its own password: select the wing on /admin.html and
   enter its password. The owner password (`ADMIN_PASSWORD`) creates wings,
   resets wing passwords, and can open every wing. Wings created before
   per-wing passwords have no wing password until the owner sets one with
   "Reset selected wing password". Wrong passwords are rate-limited
   (10 failures per IP per wing / owner password per 15 minutes).

Deploy as a Node web service (e.g. Render): set both variables, build `npm install`, start `npm start`.
Limits: no deadline switch. Authentication is checked on the server for
every admin request, so a wing password only works for its own wing.
