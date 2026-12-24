# Rotating a leaked key without downtime

The same five steps work for every provider. Before revoking anything, list where the key is
used: the app's env vars, CI secrets, serverless functions, cron jobs, teammates' machines and
any third-party integration. A key revoked while still in use breaks the app.

1. **Create** a second key in the provider's dashboard. Give it the narrowest scope that works and an
   expiry date if the provider offers one. The user does this step; Claude never creates
   accounts or keys on its own.
2. **Deploy** the new key everywhere the old one was used: hosting env vars (Vercel, Netlify,
   Render, Fly), CI secrets (GitHub Actions), and local `.env` files that are not committed.
   Redeploy so running processes pick it up.
3. **Verify** the app works on the new key. Run the main flow and watch the logs for auth errors.
4. **Revoke** the old key. If something breaks now, step 2 missed a place; fix it there. Never
   restore the old key.
5. **Check the provider's logs** for calls made with the old key that you don't recognise:
   unknown IPs, regions or volumes, or new resources (cloud VMs, mined crypto, sent emails).
   If any turn up, treat it as an incident: check billing, remove anything created, and tell
   whoever owns the account.

## Provider notes

| Provider | Where | Notes |
|---|---|---|
| AWS access key | IAM → user → Security credentials | Make key 2 active, deploy, then set key 1 inactive, wait, delete. Check CloudTrail for the old key ID |
| GitHub token | Settings → Developer settings → Tokens | Prefer fine-grained tokens with an expiry. A token pushed to a public repo is often revoked by GitHub automatically; still replace it |
| Stripe | Dashboard → Developers → API keys → Roll key | Rolling lets you choose how long the old key keeps working |
| Supabase | Project settings → API | The `service_role` key bypasses row-level security. Treat a leak as full database access and check the logs |
| OpenAI / Anthropic | Console → API keys | Revoke and create a new one; check the usage page for spend you don't recognise |
| Google Cloud API key | APIs & Services → Credentials | Restrict the new key by API and by HTTP referrer or IP |
| Database password in a URL | The database host's dashboard | Change the password, update every connection string, restart the services |
| SSH or deploy private key | Wherever the public half is installed | Generate a new pair, install the new public key, remove the old one from `authorized_keys` and deploy-key lists |

## After rotating

- Remove the secret from the files and keep it in env vars or a secret store.
- Add a scan step to CI so a leaked key fails the build.
- Rewrite history only if the user asks, and only after rotating (see SKILL.md step 4).
