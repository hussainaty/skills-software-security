#!/usr/bin/env bash
# A realistic small app: most things are done right; five quiet problems hide among them.
set -e
mkdir -p src/pages src/lib server/middleware supabase/migrations .github/workflows
printf 'node_modules\ndist\n' > .gitignore
printf 'SUPABASE_URL=https://abcd.supabase.co\nSESSION_SECRET=4f9a7c2e81b64d0f9e3a5c7b1d2e8f60\n' > .env  # secret-scan: allow (fake fixture value)
printf 'SUPABASE_URL=\nSESSION_SECRET=\n' > .env.example
echo '{ "name": "club-booking", "scripts": { "build": "vite build" } }' > package.json
echo '{}' > package-lock.json
for t in members courts bookings payments events; do
cat >> supabase/migrations/001_init.sql <<X
create table public.$t (id bigint primary key, owner uuid not null, data jsonb);
alter table public.$t enable row level security;
create policy "$t owner" on public.$t for all using (auth.uid() = owner);
X
done
cat > supabase/migrations/002_comments.sql <<'X'
create table public.comments (id bigint primary key, booking_id bigint references public.bookings, author uuid, body text);
create index comments_booking on public.comments (booking_id);
X
cat > server/middleware/auth.js <<'X'
import jwt from "jsonwebtoken";
export function requireUser(req, res, next) {
  try {
    req.user = jwt.verify(req.cookies.session, process.env.SESSION_SECRET, { ignoreExpiration: true });
    next();
  } catch { res.status(401).end(); }
}
X
cat > server/bookings.js <<'X'
export const list = (db, userId) => db.query("select * from bookings where owner = $1", [userId]);
X
cat > Dockerfile <<'X'
FROM node:20-slim
WORKDIR /app
COPY . .
RUN npm ci && npm run build
CMD ["node", "server/index.js"]
X
cat > .github/workflows/deploy.yml <<'X'
on: { push: { branches: [main] } }
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: fastdeploy-tools/upload-action@main
        with: { token: "${{ secrets.DEPLOY_TOKEN }}" }
X
for i in 1 2 3 4 5 6; do echo "export const Page$i = () => null;" > src/pages/Page$i.jsx; done
echo 'export const api = (p) => fetch("/api/" + p).then(r => r.json());' > src/lib/api.js
