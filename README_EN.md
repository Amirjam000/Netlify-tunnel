# Netlify-tunnel

Xray **XHTTP** over **Netlify Edge Functions**. Clients connect to `*.netlify.app`; an edge function relays every request to your server. Free, and independent from [Gcore-tunnel](https://github.com/Amirjam000/Gcore-tunnel) (both can live in one Auto balancer).

## Key finding

Netlify answers **429** to any request whose **Referer** carries `x_padding`, which is where Xray puts XHTTP padding by default. Move the padding into the URL query (no server change needed):

```json
"xPaddingObfsMode": true, "xPaddingPlacement": "query", "xPaddingKey": "x_padding"
```

Requires a recent Xray core (v26+). WebSocket does not work on Netlify Edge Functions; use XHTTP `packet-up`.

## Setup

1. Add [`client/server-inbound.json`](client/server-inbound.json) to Xray on your server.
2. Add [`docs/nginx-location.conf`](docs/nginx-location.conf) to your 443 server block, reload nginx.
3. Fork this repo; change the `"/xh/*"` path in `netlify/edge-functions/relay.ts` to your own secret prefix.
4. Netlify: Add new project → Import from GitHub → your fork (publish dir `public`).
5. Environment variable `ORIGIN` = `https://your-server.example.com` (valid HTTPS certificate).
6. Access & security → Visitor access → **None** (otherwise 401), then Trigger deploy.
7. Fill [`client/xhttp-netlify.json`](client/xhttp-netlify.json) with your site and UUID.

CLI alternative: `npm i -g netlify-cli && netlify login && netlify deploy --prod --dir public`.

Quick check: a POST to `https://YOUR-SITE.netlify.app/xh/x000/<uuid>/0` returning **400** means it reached Xray. 401 = visitor access on, 429 = padding still in Referer, 502 = wrong ORIGIN.

Author: **Amirjam000** · MIT License.
