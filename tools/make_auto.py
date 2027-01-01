#!/usr/bin/env python3
# Netlify-tunnel — by Amirjam000 (https://github.com/Amirjam000) — MIT
"""Build one "Auto" Xray config for a Netlify XHTTP relay.

Your one vless:// link (with your own site as host) becomes many balancer
members: every Netlify edge IP x every "white" SNI (sites hosted on Netlify that
are not filtered). *.netlify.app itself is filtered in Iran, so each member
uses another Netlify-hosted name as SNI while Host stays your site. Xray keeps
using the healthiest, fastest member (leastLoad + burstObservatory).

  python3 tools/make_auto.py "vless://...your link..." > auto.json
  python3 tools/make_auto.py link.txt --edges 6 --snis kubernetes.io,vuejs.org > auto.json
  python3 tools/make_auto.py link.txt --name "Netlify Auto" --array > sub.json

Needs a client with Xray-core 26.2.6+ (current v2rayNG); older cores ignore the
padding settings and Netlify answers 429.
Import in v2rayNG: + -> Import config from clipboard / file.
"""
import argparse, json, os, sys, urllib.parse as up, urllib.request

FPS = ("chrome", "safari", "edge")
# Tested end-to-end through Netlify (2026-12-31). Add your own with --snis.
SNIS = ["kubernetes.io", "letsencrypt.org", "vitejs.dev", "gatsbyjs.com", "www.netlify.com",
        "vuejs.org", "gohugo.io", "nixos.org", "scipy.org", "sass-lang.com", "asana.com",
        "docusign.com", "lencr.org", "ghost.org", "hexo.io", "videojs.org"]
EDGES = ["75.2.60.5", "99.83.231.61", "52.52.192.191", "13.52.188.95"]
LIST_URL = "https://amirjam000.github.io/Netlify-tunnel/data/netlify-edges.json"
HERE = os.path.dirname(os.path.abspath(__file__))


def edge_list():
    for src in (os.path.join(HERE, "..", "data", "netlify-edges.json"), LIST_URL):
        try:
            if src.startswith("http"):
                with urllib.request.urlopen(src, timeout=8) as r:
                    d = json.load(r)
            else:
                d = json.load(open(src))
            ips = [i for i in EDGES if i in d["ips"]] + [i for i in d["ips"] if i not in EDGES]
            return ips or EDGES
        except Exception:
            pass
    return EDGES


def parse(link):
    u = up.urlsplit(link.strip())
    if u.scheme != "vless":
        sys.exit("need a vless:// XHTTP link")
    q = {k: v[0] for k, v in up.parse_qs(u.query).items()}
    if q.get("type") != "xhttp":
        sys.exit("the link must be type=xhttp (Netlify edge functions do not do WebSocket)")
    extra = {}
    if q.get("extra"):
        try:
            extra = json.loads(q["extra"])
        except Exception:
            pass
    extra.setdefault("xPaddingObfsMode", True)
    extra.setdefault("xPaddingPlacement", "query")
    extra.setdefault("xPaddingKey", "x_padding")
    site = q.get("host") or q.get("sni") or u.hostname
    return {"uuid": up.unquote(u.username), "port": u.port or 443, "site": site,
            "path": q.get("path", "/"), "mode": q.get("mode", "packet-up"), "extra": extra,
            "enc": q.get("encryption", "none") or "none"}


def member(c, ip, sni, i):
    xs = {"path": c["path"], "host": c["site"], "mode": c["mode"]}
    xs.update(c["extra"])
    return {"tag": f"lb-{i:02d}", "protocol": "vless",
            "settings": {"address": ip, "port": c["port"], "id": c["uuid"], "encryption": c["enc"]},
            "streamSettings": {"network": "xhttp", "security": "tls",
                               "tlsSettings": {"serverName": sni, "fingerprint": FPS[i % 3],
                                               "alpn": ["h2", "http/1.1"]},
                               "xhttpSettings": xs}}


def build(c, edges, snis, name):
    outs = []
    for k, sni in enumerate(snis):
        for e in range(len(edges)):
            ip = edges[(k + e) % len(edges)]
            outs.append(member(c, ip, sni, len(outs)))
            if e + 1 >= 2:          # two edges per SNI keeps the probe load small
                break
    return {
        "remarks": name,
        "log": {"loglevel": "warning"},
        "dns": {"servers": ["1.1.1.1", "8.8.8.8"], "queryStrategy": "UseIPv4"},
        "inbounds": [{"tag": "socks", "port": 10808, "listen": "127.0.0.1", "protocol": "socks",
                      "settings": {"udp": True}, "sniffing": {"enabled": True, "destOverride": ["http", "tls"]}},
                     {"tag": "http", "port": 10809, "listen": "127.0.0.1", "protocol": "http"}],
        "outbounds": outs + [{"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"}],
        "burstObservatory": {"subjectSelector": ["lb-"],
                             "pingConfig": {"destination": "https://www.gstatic.com/generate_204",
                                            "interval": "90s", "connectivity": "", "timeout": "6s", "sampling": 2}},
        "routing": {"domainStrategy": "AsIs",
                    "balancers": [{"tag": "best", "selector": ["lb-"],
                                   "strategy": {"type": "leastLoad", "settings": {"expected": 1, "maxRTT": "2500ms", "tolerance": 0.3}},
                                   "fallbackTag": "lb-00"}],
                    "rules": [{"type": "field", "network": "udp", "port": "443", "outboundTag": "block"},
                              {"type": "field", "ip": ["geoip:private"], "outboundTag": "direct"},
                              {"type": "field", "network": "tcp,udp", "balancerTag": "best"}]},
    }


def main():
    ap = argparse.ArgumentParser(description="Netlify XHTTP Auto config builder")
    ap.add_argument("link", help="vless:// link or a file holding it")
    ap.add_argument("--edges", type=int, default=4, help="how many Netlify edge IPs to use")
    ap.add_argument("--ips", help="comma separated edge IPs (e.g. from the scanner)")
    ap.add_argument("--snis", help="comma separated SNIs (default: tested list)")
    ap.add_argument("--name", default="⚡ Netlify Auto")
    ap.add_argument("--array", action="store_true", help="wrap in a JSON array (subscription)")
    a = ap.parse_args()
    link = open(a.link).read().split()[0] if os.path.isfile(a.link) else a.link
    c = parse(link)
    edges = [x.strip() for x in a.ips.split(",")] if a.ips else edge_list()[: a.edges]
    snis = [x.strip() for x in a.snis.split(",")] if a.snis else SNIS
    cfg = build(c, edges, snis, a.name)
    json.dump([cfg] if a.array else cfg, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")
    print(f"{len(cfg['outbounds']) - 2} members: {len(snis)} SNIs over {len(edges)} edges", file=sys.stderr)


if __name__ == "__main__":
    main()
