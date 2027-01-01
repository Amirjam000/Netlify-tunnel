#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Netlify Tunnel Scanner — clean IP + SNI finder for a Netlify XHTTP relay.

Just run it:   python3 netlify_scan.py
A menu asks for your vless:// link (or uses the default saved below) and the
scan mode. Only the Python 3 standard library is needed. xray-core is
downloaded automatically for the real speed test (or put it next to the script).

How it tests (v2)
  step 1  every IP x every SNI: TCP + TLS handshake with that SNI and a valid
          Netlify certificate (this is exactly what your ISP's DPI sees).
          It never touches your relay, so it cannot trip Netlify's rate limit.
  step 2  REAL connection: the best IP+SNI pairs are opened through xray-core
          with your own link and a real page is loaded through the tunnel,
          twice per pair. Only pairs that pass are written as links.
  step 3  download speed on the best few.

Modes
  1  Quick     – all Netlify edges x 25 common SNIs, real test top 12
  2  Full      – edges from DNS in many regions (+IPv6) x all 108 SNIs, real test top 20
  3  Deep      – Full + more DNS regions, 3 tries per pair, real test top 30
  4  SNI scan  – best IPs x all SNIs (+ your own SNIs), real test
  5  Custom    – your own IPs / CIDRs x SNIs, real test
  6  Real test – real connection + speed again on saved results
  7  Single IP – one IP x all SNIs, real test

Output: netlify_results.csv and netlify_best_links.txt (only real-tested links).
Netlify has few IPv4 edges (about 18; the /24s around them are not Netlify),
so the wide part of the scan is IP x SNI, not big IP ranges.
Run it from the network you will actually use (same ISP / mobile operator).

CLI (optional): python3 netlify_scan.py --mode 2 --link "vless://..." --yes
"""
import argparse, concurrent.futures as cf, csv, io, ipaddress, json, os
import platform, random, shutil, socket, ssl, statistics, subprocess, sys
import tempfile, time, urllib.parse, urllib.request, zipfile

# ----------------------------------------------------------------------------
# Default link — paste your own vless:// XHTTP link here (optional).
DEFAULT_LINK = ""
# ----------------------------------------------------------------------------

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS_CSV = os.path.join(HERE, "netlify_results.csv")
LINKS_TXT = os.path.join(HERE, "netlify_best_links.txt")

# Client subnets for DNS (ECS) discovery: Iran ISPs + nearby regions + far ones.
ECS = [
    "5.160.0.0/16", "2.176.0.0/16", "2.144.0.0/16", "31.56.0.0/16",
    "37.98.0.0/16", "46.224.0.0/16", "78.38.0.0/16", "85.185.0.0/16",
    "94.182.0.0/16", "151.232.0.0/16", "185.112.32.0/22", "188.208.0.0/16",
    "5.200.0.0/16", "91.98.0.0/16", "176.65.0.0/16", "86.55.0.0/16",
    "185.244.0.0/16", "88.255.0.0/16", "78.160.0.0/16", "94.200.0.0/16",
    "5.30.0.0/16", "46.4.0.0/16", "88.198.0.0/16", "5.9.0.0/16",
    "51.15.0.0/16", "62.210.0.0/16", "145.239.0.0/16", "77.88.0.0/16",
    "13.48.0.0/16", "15.161.0.0/16", "18.130.0.0/16", "3.0.0.0/16",
    "13.232.0.0/16", "8.8.8.0/24", "1.1.1.0/24", "202.12.0.0/16",
]
ANYCAST = ["75.2.60.5", "99.83.231.61"]
# Netlify edges seen 2027-01-01 (fresh list is also loaded from GitHub).
EDGES = [
    "3.33.186.135", "13.52.188.95", "13.215.239.219", "15.197.167.90",
    "15.229.173.185", "16.179.249.222", "18.208.88.157", "35.157.26.135",
    "52.52.192.191", "52.74.6.109", "54.232.119.62", "54.253.94.210",
    "63.176.8.12", "63.176.8.218", "75.2.60.5", "98.84.224.111",
    "99.83.231.61", "104.198.14.52",
]
# Sites hosted on Netlify: each one returns its own valid certificate from any
# Netlify edge (checked 2027-01-01), so xray's certificate check passes with it.
# Netlify then routes by the Host header to your relay site.
SNI_LIST = [
    "kubernetes.io", "letsencrypt.org", "vitejs.dev", "gatsbyjs.com",
    "vuejs.org", "gohugo.io", "nixos.org", "scipy.org", "sass-lang.com",
    "asana.com", "docusign.com", "prettier.io", "eslint.org", "babeljs.io",
    "helm.sh", "prometheus.io", "istio.io", "jestjs.io", "redux.js.org",
    "storybook.js.org", "mui.com", "yarnpkg.com", "lodash.com", "vitest.dev",
    "vite.dev", "jamstack.org", "www.smashingmagazine.com", "cert-manager.io",
    "etcd.io", "fluxcd.io", "knative.dev", "cilium.io", "containerd.io",
    "opentelemetry.io", "gridsome.org", "www.11ty.dev", "pinia.vuejs.org",
    "router.vuejs.org", "vueuse.org", "vitepress.dev", "vuepress.vuejs.org",
    "biomejs.dev", "thanos.io", "jaegertracing.io", "falco.org", "kyverno.io",
    "dapr.io", "keda.sh", "crossplane.io", "longhorn.io", "vitess.io",
    "tikv.org", "www.gatsbyjs.com", "emberjs.com", "htmx.org", "kustomize.io",
    "kind.sigs.k8s.io", "minikube.sigs.k8s.io", "cluster-api.sigs.k8s.io",
    "gateway-api.sigs.k8s.io", "krew.sigs.k8s.io", "www.cockroachlabs.com",
    "www.apollographql.com", "tauri.app", "www.kubernetes.io", "reactnative.dev",
    "nx.dev", "testing-library.com", "vuex.vuejs.org", "cli.vuejs.org",
    "v2.vuejs.org", "nuxtjs.org", "feathericons.com", "ml5js.org", "xarray.dev",
    "elixir-lang.org", "www.erlang.org", "ghost.org", "decapcms.org",
    "middlemanapp.com", "hexo.io", "kubeflow.org", "kubeedge.io", "volcano.sh",
    "karmada.io", "fluentd.org", "envoyproxy.io", "www.envoyproxy.io",
    "traefik.io", "coredns.io", "spiffe.io", "notaryproject.dev",
    "theupdateframework.io", "in-toto.io", "sigstore.dev", "openpolicyagent.org",
    "cloudevents.io", "velero.io", "tekton.dev", "operatorframework.io",
    "kubebuilder.io", "kops.sigs.k8s.io", "www.netlify.com",
    "answers.netlify.com", "developers.netlify.com", "docs.netlify.com",
    "app.netlify.com", "netlify.com",
]
QUICK_SNIS = 25
ECS_WIDE = [f"{a}.{(a * 73) % 256}.0.0/16" for a in range(1, 224, 3)
            if a not in (10, 127)]
TEST_URL = ("www.gstatic.com", "/generate_204")

C = {"g": "\033[92m", "y": "\033[93m", "r": "\033[91m", "c": "\033[96m",
     "b": "\033[1m", "x": "\033[0m"}
if os.name == "nt":
    os.system("")          # enable ANSI colours on Windows 10+


def col(t, c):
    return f"{C[c]}{t}{C['x']}"


# ---------------------------------------------------------------- link parse
def parse_link(link):
    u = urllib.parse.urlsplit(link.strip())
    if u.scheme != "vless":
        raise ValueError("only vless:// links are supported")
    q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
    extra = {}
    if q.get("extra"):
        try:
            extra = json.loads(q["extra"])
        except Exception:
            pass
    site = q.get("host") or q.get("sni") or u.hostname
    return {
        "uuid": urllib.parse.unquote(u.username or ""),
        "address": u.hostname, "port": u.port or 443,
        "site": site, "sni": q.get("sni") or site,
        "path": q.get("path", "/"), "mode": q.get("mode", "auto"),
        "fp": q.get("fp", "chrome"), "alpn": q.get("alpn", "h2,http/1.1"),
        "enc": q.get("encryption", "none") or "none",
        "flow": q.get("flow", ""),
        "type": q.get("type", "xhttp"), "extra": extra, "query": q,
        "name": urllib.parse.unquote(u.fragment or "Netlify"),
    }


def build_link(cfg, ip, sni=None, name=None):
    q = dict(cfg["query"])
    q["sni"] = sni or cfg["sni"]
    q["host"] = cfg["site"]
    qs = urllib.parse.urlencode(q, quote_via=urllib.parse.quote)
    tag = urllib.parse.quote(name or f"{cfg['name']} {ip}")
    h = f"[{ip}]" if ":" in ip else ip
    return f"vless://{cfg['uuid']}@{h}:{cfg['port']}?{qs}#{tag}"


def outbound(cfg, ip, sni, tag):
    xs = {"path": cfg["path"], "host": cfg["site"], "mode": cfg["mode"]}
    xs.update(cfg["extra"])
    st = {"address": ip, "port": cfg["port"], "id": cfg["uuid"],
          "encryption": cfg["enc"]}
    if cfg["flow"]:
        st["flow"] = cfg["flow"]
    return {
        "tag": tag, "protocol": "vless", "settings": st,
        "streamSettings": {
            "network": cfg["type"], "security": "tls",
            "tlsSettings": {"serverName": sni or cfg["sni"],
                            "fingerprint": cfg["fp"],
                            "alpn": cfg["alpn"].split(",")},
            "xhttpSettings": xs},
    }


def xray_multi(cfg, pairs, base):
    """one xray process, one socks port per (ip, sni) pair"""
    ins, outs, rules = [], [], []
    for i, (ip, sni) in enumerate(pairs):
        ins.append({"tag": f"i{i}", "port": base + i, "listen": "127.0.0.1",
                    "protocol": "socks", "settings": {"udp": False}})
        outs.append(outbound(cfg, ip, sni, f"o{i}"))
        rules.append({"type": "field", "inboundTag": [f"i{i}"], "outboundTag": f"o{i}"})
    return {"log": {"loglevel": "none"}, "inbounds": ins, "outbounds": outs,
            "routing": {"rules": rules}}


# ---------------------------------------------------------------- discovery
def doh(name, ecs, qtype="A"):
    out = set()
    url = (f"https://dns.google/resolve?name={name}&type={qtype}"
           f"&edns_client_subnet={ecs}")
    want = 1 if qtype == "A" else 28
    try:
        with urllib.request.urlopen(url, timeout=6) as r:
            for a in json.load(r).get("Answer", []):
                if a.get("type") == want:
                    out.add(a["data"])
    except Exception:
        pass
    return out


LIST_URL = "https://amirjam000.github.io/Netlify-tunnel/data/netlify-edges.json"


def edge_list(v6=False):
    try:
        with urllib.request.urlopen(LIST_URL, timeout=8) as r:
            d = json.load(r)
        print(col(f"[*] edge list {d.get('updated', '')}: {len(d['ips'])} IPv4, "
                  f"{len(d.get('ipv6', []))} IPv6", "c"))
        return set(d["ips"]) | (set(d.get("ipv6", [])) if v6 else set())
    except Exception:
        return set()


def discover(site, v6=False, wide=False):
    ips = set(EDGES) | edge_list(v6)
    names = [site, "apex-loadbalancer.netlify.com", "netlifyglobalcdn.com",
             "kubernetes.io", "vitejs.dev", "letsencrypt.org"]
    regions = ECS + (ECS_WIDE if wide else [])
    jobs = [(n, e, "A") for n in names for e in regions]
    if v6:
        jobs += [(n, e, "AAAA") for n in names[:2] for e in ECS[:16]]
    with cf.ThreadPoolExecutor(64) as ex:
        for s in ex.map(lambda j: doh(*j), jobs):
            ips |= s
    try:
        ips |= {a[4][0] for a in socket.getaddrinfo(site, 443, socket.AF_INET)}
    except Exception:
        pass
    return ips


def hosts_of(cidr):
    net = ipaddress.ip_network(cidr, strict=False)
    if net.num_addresses == 1:
        return [str(net.network_address)]
    return [str(h) for h in net.hosts()]


# ---------------------------------------------------------------- step 1: TLS x SNI
def tls_once(ip, sni, port, timeout):
    """TCP + TLS with this SNI; the edge must return a valid cert for it."""
    t0 = time.perf_counter()
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        ctx = ssl.create_default_context()
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        c = ctx.wrap_socket(s, server_hostname=sni)
        dt = time.perf_counter() - t0
        c.close()
        return dt
    finally:
        s.close()


def tls_probe(ip, sni, port, tries, timeout):
    lat = []
    for _ in range(tries):
        try:
            lat.append(tls_once(ip, sni, port, timeout))
        except Exception:
            pass
    if not lat:
        return None
    jit = round(statistics.pstdev(lat) * 1000) if len(lat) > 1 else 0
    return {"ip": ip, "sni": sni, "ok": len(lat), "tries": tries,
            "tls_ms": round(statistics.median(lat) * 1000), "jitter": jit,
            "real_ms": "", "real_ok": "", "mbps": ""}


def tls_scan(ips, snis, port, tries, timeout, threads):
    ips = sorted(set(ips), key=lambda x: ipaddress.ip_address(x).packed.rjust(16, b"\0"))
    jobs = [(ip, s) for ip in ips for s in snis]
    print(col(f"[*] step 1: {len(ips)} IPs x {len(snis)} SNIs = {len(jobs)} pairs, "
              f"{tries} tries each", "c"))
    res, done, t0 = [], 0, time.time()
    alive_ip = set()
    with cf.ThreadPoolExecutor(threads) as ex:
        futs = [ex.submit(tls_probe, ip, s, port, tries, timeout) for ip, s in jobs]
        try:
            for f in cf.as_completed(futs):
                done += 1
                r = f.result()
                if r:
                    res.append(r)
                    if r["ip"] not in alive_ip:
                        alive_ip.add(r["ip"])
                        print(f"  {col('✓', 'g')} {r['ip']:<16} {r['tls_ms']:>5} ms  ({r['sni']})")
                if done % 300 == 0:
                    print(col(f"  .. {done}/{len(jobs)}  ok pairs {len(res)}  "
                              f"IPs {len(alive_ip)}  {int(time.time() - t0)}s", "y"))
        except KeyboardInterrupt:
            print(col("\n[!] stopped, keeping what was found", "y"))
            for f in futs:
                f.cancel()
    res.sort(key=lambda r: (1 - r["ok"] / r["tries"], r["tls_ms"] + r["jitter"]))
    print(col(f"[*] step 1 done: {len(res)} pairs pass, {len(alive_ip)} IPs, "
              f"{int(time.time() - t0)}s", "c"))
    return res


def pick(res, n, per_ip=3, per_sni=2):
    """best pairs, spread over many IPs and many SNIs"""
    out, ci, cs = [], {}, {}
    for r in res:
        if ci.get(r["ip"], 0) >= per_ip or cs.get(r["sni"], 0) >= per_sni:
            continue
        out.append(r)
        ci[r["ip"]] = ci.get(r["ip"], 0) + 1
        cs[r["sni"]] = cs.get(r["sni"], 0) + 1
        if len(out) >= n:
            return out
    for r in res:                      # fill up if the spread was too strict
        if len(out) >= n:
            break
        if r not in out:
            out.append(r)
    return out


# ---------------------------------------------------------------- step 2: real
def find_xray():
    names = ["xray.exe", "xray"] if os.name == "nt" else ["xray"]
    for n in names:
        p = os.path.join(HERE, "xray-core", n)
        if os.path.isfile(p):
            return p
        p = os.path.join(HERE, n)
        if os.path.isfile(p):
            return p
    return shutil.which("xray")


def xray_asset():
    m = platform.machine().lower()
    sysname = platform.system().lower()
    if "android" in os.environ.get("PREFIX", "") or hasattr(sys, "getandroidapilevel"):
        sysname = "android"
    arch = {"x86_64": "64", "amd64": "64", "aarch64": "arm64-v8a",
            "arm64": "arm64-v8a", "armv7l": "arm32-v7a", "i686": "32",
            "x86": "32"}.get(m, "64")
    if sysname == "windows":
        return f"Xray-windows-{arch}.zip"
    if sysname == "darwin":
        return f"Xray-macos-{'arm64-v8a' if 'arm' in m else '64'}.zip"
    if sysname == "android":
        return f"Xray-android-{arch}.zip"
    return f"Xray-linux-{arch}.zip"


def download_xray():
    asset = xray_asset()
    url = f"https://github.com/XTLS/Xray-core/releases/latest/download/{asset}"
    print(col(f"[*] downloading xray-core ({asset}) ...", "c"))
    try:
        with urllib.request.urlopen(url, timeout=60) as r:
            data = r.read()
        d = os.path.join(HERE, "xray-core")
        os.makedirs(d, exist_ok=True)
        zipfile.ZipFile(io.BytesIO(data)).extractall(d)
        p = os.path.join(d, "xray.exe" if os.name == "nt" else "xray")
        os.chmod(p, 0o755)
        print(col("[✓] xray ready", "g"))
        return p
    except Exception as e:
        print(col(f"[!] download failed ({e}). Put xray next to this script.", "r"))
        return None


def socks_get(port, host, path, nbytes, timeout):
    s = socket.create_connection(("127.0.0.1", port), timeout)
    s.settimeout(timeout)
    try:
        s.sendall(b"\x05\x01\x00")
        s.recv(2)
        hb = host.encode()
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + (443).to_bytes(2, "big"))
        r = s.recv(10)
        if len(r) < 2 or r[1] != 0:
            raise OSError("socks connect failed")
        t0 = time.perf_counter()
        c = ssl.create_default_context().wrap_socket(s, server_hostname=host)
        c.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        got, first, head = 0, None, b""
        while got < nbytes:
            b = c.recv(65536)
            if not b:
                break
            if first is None:
                first = time.perf_counter()
            if len(head) < 64:
                head += b[:64]
            got += len(b)
        end = time.perf_counter()
        return got, end - (first or t0), (first or end) - t0, head
    finally:
        s.close()


def relay_status(cfg, ip, sni):
    """HTTP status of your relay site on this edge (429 = Netlify rate limit)."""
    try:
        s = socket.create_connection((ip, cfg["port"]), 5)
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        c = ctx.wrap_socket(s, server_hostname=sni)
        c.sendall(f"GET / HTTP/1.1\r\nHost: {cfg['site']}\r\nConnection: close\r\n\r\n".encode())
        h = c.recv(256).decode("latin1")
        c.close()
        return h.split(" ")[1] if h.startswith("HTTP/") else "?"
    except Exception:
        return "?"


def real_one(port, rounds, timeout):
    lat = []
    for i in range(rounds):
        try:
            got, _, ttfb, head = socks_get(port, TEST_URL[0], TEST_URL[1], 1, timeout)
            if head.startswith(b"HTTP/1.1 204") or head.startswith(b"HTTP/1.1 200"):
                lat.append(ttfb)
        except Exception:
            pass
        if i + 1 < rounds:
            time.sleep(0.3)
    return lat


def real_phase(res, cfg, n, rounds, xray, timeout=12, conc=4):
    cand = pick(res, n)
    if not cand:
        return []
    if not xray:
        xray = find_xray() or download_xray()
    if not xray:
        print(col("[!] no xray-core: links below are NOT real-tested", "r"))
        return cand
    print(col(f"[*] step 2: REAL connection through the tunnel, {len(cand)} pairs "
              f"x {rounds} times ({conc} at a time, gentle on Netlify)", "c"))
    base = random.randint(21000, 40000)
    tmp = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(xray_multi(cfg, [(r["ip"], r["sni"]) for r in cand], base), tmp)
    tmp.close()
    try:
        p = subprocess.Popen([xray, "run", "-c", tmp.name],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError as e:
        print(col(f"[!] cannot start xray: {e}", "r"))
        os.unlink(tmp.name)
        return []
    good, limited = [], 0
    try:
        time.sleep(1.5)
        if p.poll() is not None:
            print(col("[!] xray refused the config: update xray-core (26.x needed "
                      "for encryption / xPadding links)", "r"))
            return []

        def job(i):
            return i, real_one(base + i, rounds, timeout)
        with cf.ThreadPoolExecutor(conc) as ex:
            for i, lat in ex.map(job, range(len(cand))):
                r = cand[i]
                r["real_ok"] = f"{len(lat)}/{rounds}"
                if lat:
                    r["real_ms"] = round(statistics.median(lat) * 1000)
                    good.append(r)
                    print(f"  {col('✓', 'g')} {r['ip']:<16} {r['sni']:<26} "
                          f"real {r['real_ms']:>5} ms  ok {r['real_ok']}")
                else:
                    st = relay_status(cfg, r["ip"], r["sni"])
                    why = ("Netlify 429 rate limit, retry later" if st == "429"
                           else "blocked after TLS" if st == "?" else f"relay {st}")
                    if st == "429":
                        limited += 1
                    print(f"  {col('✗', 'r')} {r['ip']:<16} {r['sni']:<26} {why}")
    finally:
        p.kill()
        try:
            os.unlink(tmp.name)
        except OSError:
            pass
    if limited:
        print(col(f"[!] {limited} edges answered 429: Netlify rate-limits an IP that "
                  "sends too much. Wait ~5 min, then mode 6 re-tests them.", "y"))
    if not good:
        st = relay_status(cfg, cand[0]["ip"], cand[0]["sni"])
        if st == "429":
            print(col("[!] Netlify answers 429 (rate limit for your IP). Wait ~5 min "
                      "and run mode 6. Don't run many scans back to back.", "y"))
        elif st in ("?", ""):
            print(col("[!] TLS passes but the tunnel does not: DPI may cut the "
                      "connection after the handshake. Try mode 2/3 or another ISP.", "y"))
        else:
            print(col(f"[!] relay answers {st} but xray fails: check your link "
                      "(uuid, path, encryption) and update xray-core.", "y"))
    good.sort(key=lambda r: (-int(r["real_ok"].split("/")[0]), r["real_ms"]))
    return good


def speed_test(xray, cfg, ip, sni, mb):
    port = random.randint(41000, 45000)
    tmp = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(xray_multi(cfg, [(ip, sni)], port), tmp)
    tmp.close()
    try:
        p = subprocess.Popen([xray, "run", "-c", tmp.name],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        os.unlink(tmp.name)
        return 0.0
    try:
        time.sleep(1.5)
        n = mb * 1024 * 1024
        got, dt, _, _ = socks_get(port, "speed.cloudflare.com", f"/__down?bytes={n}", n, 30)
        return round(got / max(dt, 0.01) / 1048576 * 8, 1) if got > 65536 else 0.0
    except Exception:
        return 0.0
    finally:
        p.kill()
        try:
            os.unlink(tmp.name)
        except OSError:
            pass


def speed_phase(res, cfg, top, mb, xray):
    xray = xray or find_xray()
    if not res or not xray or not mb:
        return res
    print(col(f"[*] step 3: download speed on top {min(top, len(res))} ({mb} MB each)", "c"))
    for r in res[:top]:
        r["mbps"] = speed_test(xray, cfg, r["ip"], r["sni"], mb)
        mark = col("⚡", "g") if r["mbps"] else col("✗", "r")
        print(f"  {mark} {r['ip']:<16} {r['sni']:<26} {r['mbps']} Mbit/s")
    tested = sorted(res[:top], key=lambda r: -float(r["mbps"] or 0))
    return tested + res[top:]


# ---------------------------------------------------------------- output
FIELDS = ["ip", "sni", "real_ms", "real_ok", "mbps", "tls_ms", "jitter", "ok", "tries"]


def save(res, cfg, top):
    with open(RESULTS_CSV, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(FIELDS)
        for r in res:
            w.writerow([r.get(k, "") for k in FIELDS])
    best = res[:max(top, 1) * 2]
    with open(LINKS_TXT, "w", encoding="utf-8") as f:
        for i, r in enumerate(best, 1):
            f.write(build_link(cfg, r["ip"], r["sni"],
                               f"Netlify #{i} {r['sni']} {r['real_ms'] or r['tls_ms']}ms") + "\n")
    print(col("\n=========== best (real tested) ===========", "b"))
    print(f"{'#':<3}{'IP':<17}{'SNI':<26}{'real ms':>8}{'ok':>6}{'Mbit/s':>8}")
    for i, r in enumerate(best[:top], 1):
        print(f"{i:<3}{r['ip']:<17}{r['sni']:<26}{str(r['real_ms']):>8}"
              f"{str(r['real_ok']):>6}{str(r['mbps']):>8}")
    if best:
        print(col(f"\n[✓] links  → {LINKS_TXT}", "g"))
        print(col(f"[✓] all    → {RESULTS_CSV}", "g"))
        print(col("\nbest link:", "b"))
        print(build_link(cfg, best[0]["ip"], best[0]["sni"], "Netlify best"))
    else:
        print(col("nothing passed the real test — try Full/Deep, SNI scan, "
                  "or wait 5 min if Netlify rate-limited you", "r"))


def load_saved():
    if not os.path.isfile(RESULTS_CSV):
        return []
    out = []
    for r in csv.DictReader(open(RESULTS_CSV, encoding="utf-8")):
        if "tls_ms" not in r:
            continue
        for k in ("tls_ms", "jitter", "ok", "tries"):
            r[k] = int(r[k] or 0)
        out.append(r)
    return out


# ---------------------------------------------------------------- modes
def ask(prompt, default=""):
    try:
        v = input(f"{prompt} " + (f"[{default}] " if default != "" else ""))
    except EOFError:
        v = ""
    return v.strip() or str(default)


def read_items(src):
    if os.path.isfile(src):
        return [l.strip() for l in open(src) if l.strip() and not l.startswith("#")]
    return [x.strip() for x in src.replace("\n", ",").split(",") if x.strip()]


def run(mode, cfg, a):
    site, port = cfg["site"], cfg["port"]
    T, TO, TH = a.tries, a.timeout, a.threads
    snis_all = list(SNI_LIST)
    if a.sni:
        snis_all = read_items(a.sni) + [s for s in snis_all if s not in read_items(a.sni)]
    if mode in ("1", "2", "3", "4"):
        print(col(f"[*] finding Netlify edges ...", "c"))
        seeds = discover(site, v6=mode in ("2", "3") and a.v6, wide=mode == "3")
        seeds = {s for s in seeds if a.v6 or ":" not in s}
        print(col(f"[*] {len(seeds)} edges", "c"))
    if mode == "1":
        res = tls_scan(seeds, snis_all[:QUICK_SNIS], port, T, TO, TH)
        res = real_phase(res, cfg, a.real or 12, a.rounds, a.xray)
    elif mode == "2":
        res = tls_scan(seeds, snis_all, port, T, TO, TH)
        res = real_phase(res, cfg, a.real or 20, a.rounds, a.xray)
    elif mode == "3":
        res = tls_scan(seeds, snis_all, port, max(T, 3), TO, TH)
        res = real_phase(res, cfg, a.real or 30, max(a.rounds, 3), a.xray)
    elif mode == "4":
        extra = read_items(ask("extra SNIs (comma separated or file, Enter = none):", ""))
        quick = tls_scan(seeds, snis_all[:6], port, 2, TO, TH)
        base = list(dict.fromkeys(r["ip"] for r in quick))[:5] or sorted(seeds)[:5]
        res = tls_scan(base, extra + snis_all, port, T, TO, TH)
        res = real_phase(res, cfg, a.real or 24, a.rounds, a.xray)
    elif mode == "5":
        ips = set()
        for it in read_items(ask("IPs/CIDRs comma separated, or a file path:")):
            try:
                ips |= set(hosts_of(it))
            except ValueError:
                print(col(f"  skip {it}", "y"))
        res = tls_scan(ips, snis_all[:QUICK_SNIS], port, T, TO, TH)
        res = real_phase(res, cfg, a.real or 16, a.rounds, a.xray)
    elif mode == "6":
        saved = load_saved()
        if not saved:
            print(col("no saved results yet — run a scan first", "r"))
            return
        res = real_phase(saved, cfg, a.real or 16, a.rounds, a.xray)
    elif mode == "7":
        ip = ask("IP:")
        res = tls_scan([ip], snis_all, port, T, TO, TH)
        res = real_phase(res, cfg, a.real or 12, max(a.rounds, 3), a.xray)
    else:
        print("unknown mode")
        return
    if res and a.mb:
        res = speed_phase(res, cfg, a.speed_top, a.mb, a.xray)
    save(res, cfg, a.top)


def main():
    ap = argparse.ArgumentParser(description="Netlify tunnel clean IP + SNI scanner (real test)")
    ap.add_argument("--link", help="vless:// XHTTP link (else asked / DEFAULT_LINK)")
    ap.add_argument("--mode", help="1..7 (else menu)")
    ap.add_argument("--tries", type=int, default=2, help="TLS tries per IP+SNI")
    ap.add_argument("--timeout", type=float, default=3)
    ap.add_argument("--threads", type=int, default=200)
    ap.add_argument("--real", type=int, default=0, help="pairs for the real test")
    ap.add_argument("--rounds", type=int, default=2, help="real tests per pair")
    ap.add_argument("--top", type=int, default=10)
    ap.add_argument("--mb", type=int, default=3, help="MB per speed test (0 = skip)")
    ap.add_argument("--speed-top", type=int, default=3)
    ap.add_argument("--sni", help="your own SNIs first (comma list or file)")
    ap.add_argument("--v6", action="store_true", help="include IPv6 edges")
    ap.add_argument("--xray", help="path to xray-core")
    ap.add_argument("--yes", action="store_true", help="no questions")
    a = ap.parse_args()

    print(col("\n  Netlify Tunnel Scanner v2 (real test)\n", "b"))
    link = a.link or DEFAULT_LINK
    if not a.link and not a.yes:
        hint = "Enter = default link" if DEFAULT_LINK else ""
        v = ask(f"paste your vless:// link {hint}:", "")
        link = v or link
    try:
        cfg = parse_link(link)
    except Exception as e:
        print(col(f"bad link: {e}", "r"))
        sys.exit(1)
    print(col(f"site {cfg['site']}  path {cfg['path']}  mode {cfg['mode']}  "
              f"enc {'on' if cfg['enc'] != 'none' else 'off'}", "c"))
    if not a.xray and not find_xray():
        a.xray = download_xray()

    while True:
        mode = a.mode
        if not mode:
            print(col("\n 1) Quick   2) Full   3) Deep   4) SNI scan", "b"))
            print(col(" 5) Custom IPs   6) Real test saved   7) Single IP   0) Exit", "b"))
            mode = ask("mode:", "2")
        if mode == "0":
            break
        try:
            run(mode, cfg, a)
        except KeyboardInterrupt:
            print(col("\n[!] cancelled", "y"))
        if a.mode:
            break


if __name__ == "__main__":
    main()
