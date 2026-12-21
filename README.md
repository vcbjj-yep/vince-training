# vince-training (private, personal - NOT part of VCBJJ)
Serves /vince-training-log, /kate-health-dashboard, /swt from `public/`, behind Cloudflare Access (only Vince).
Live saving: the training log stores every tap in D1 (`vcbjj-training`, table `kv`) through /api/kv.
Set `TEAM_DOMAIN` (e.g. yourteam.cloudflareaccess.com) and `POLICY_AUD` in wrangler.jsonc after creating the Access app. Until set, the Worker refuses every request.
Never make this repo public. Update a page by replacing its file in `public/` and pushing to main.
