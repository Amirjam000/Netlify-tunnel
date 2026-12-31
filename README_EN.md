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

## Clean IP scanner

`scanner/netlify_scan.py` needs only Python 3. Run it and paste your vless link:

```bash
python3 scanner/netlify_scan.py
```

Modes: 1 Quick (your site's Netlify edges via DNS from 36 regions + anycast), 2 Full (+ each /24), 3 Deep (/22 + known Netlify ranges, 5 tries), 4 SNI scan (Netlify serves your Host behind any SNI it hosts), 5 Custom IPs/CIDRs/file, 6 Speed test saved results, 7 Single IP. An IP is clean when TLS works, Netlify answers and the edge forwards to your origin. xray-core is downloaded automatically for a real in-tunnel speed test. Output: `netlify_best_links.txt` (ready links) and `netlify_results.csv`. Run it from the network you will use.

Non-interactive: `python3 scanner/netlify_scan.py --link "vless://..." --mode 2 --yes --speed`

Browser version (phone, nothing to install): https://amirjam000.github.io/Netlify-tunnel/scanner/ — paste your config, pick a mode, get IPs sorted by quality, ping or stability with ready links. A browser cannot test in-tunnel speed or SNI; use the Python version for that.

## Auto config

`tools/make_auto.py` turns your one vless:// XHTTP link into an Auto balancer config: every Netlify edge x every tested "white" SNI (Netlify-hosted sites), Host stays your site. `python3 tools/make_auto.py "vless://..." > auto.json`, then import in v2rayNG. Needs Xray-core 26.2.6+.
