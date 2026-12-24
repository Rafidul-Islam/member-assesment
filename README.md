# Wing recruitment
1. Create a free PostgreSQL database (e.g. Neon or Supabase).
2. `npm install`, copy `.env.example` to `.env`, fill it in.
3. `node --env-file=.env server.js` (Node 20.6+).
4. Add wings and questions at /admin.html. Students apply at /.

Deploy as a Node web service (e.g. Render): set both variables, build `npm install`, start `npm start`.
Limits: one shared admin password (every admin sees every wing), no rate limiting, no deadline switch.
