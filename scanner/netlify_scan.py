#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Netlify Tunnel Scanner — clean IP + SNI finder for a Netlify XHTTP relay.

Just run it:   python3 netlify_scan.py
A menu asks for your vless:// link (or uses the default saved below) and the
scan mode. Only the Python 3 standard library is needed. xray-core is
downloaded automatically for the real speed test (or put it next to the script).

Modes
  1  Quick     – Netlify edges for your site (DNS from many regions) + anycast IPs
  2  Full      – Quick + every /24 around each edge
  3  Deep      – Full + /22 around each edge + known Netlify ranges, 5 tries/IP
  4  SNI scan  – which SNI names pass your ISP on the best IPs
  5  Custom    – your own IPs / CIDRs (typed or from a file)
  6  Speed     – real download test through the tunnel on saved results
  7  Single IP – detailed test of one IP

Output: netlify_results.csv and netlify_best_links.txt (ready vless links).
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
DEEP_RANGES = ["75.2.60.0/24", "99.83.231.0/24"]
SNI_LIST = [
    "{site}", "www.netlify.com", "app.netlify.com", "docs.netlify.com",
    "answers.netlify.com", "api.netlify.com", "vitejs.dev", "vuejs.org",
    "kubernetes.io", "svelte.dev", "react.dev", "angular.io", "gatsbyjs.com",
    "docusaurus.io", "astro.build", "nuxt.com", "remix.run", "tailwindcss.com",
]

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
        "path": q.get("path", "/"), "mode": q.get("mode", "packet-up"),
        "fp": q.get("fp", "chrome"), "alpn": q.get("alpn", "h2,http/1.1"),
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


def xray_config(cfg, ip, sni, port):
    xs = {"path": cfg["path"], "host": cfg["site"], "mode": cfg["mode"]}
    xs.update(cfg["extra"])
    return {
        "log": {"loglevel": "none"},
        "inbounds": [{"port": port, "listen": "127.0.0.1", "protocol": "socks",
                      "settings": {"udp": False}}],
        "outbounds": [{
            "protocol": "vless",
            "settings": {"address": ip, "port": cfg["port"],
                         "id": cfg["uuid"], "encryption": "none"},
            "streamSettings": {
                "network": "xhttp", "security": "tls",
                "tlsSettings": {"serverName": sni or cfg["sni"],
                                "fingerprint": cfg["fp"],
                                "alpn": cfg["alpn"].split(",")},
                "xhttpSettings": xs},
        }],
    }


# ---------------------------------------------------------------- discovery
def doh(name, ecs):
    out = set()
    url = (f"https://dns.google/resolve?name={name}&type=A"
           f"&edns_client_subnet={ecs}")
    try:
        with urllib.request.urlopen(url, timeout=6) as r:
            for a in json.load(r).get("Answer", []):
                if a.get("type") == 1:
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


def discover(site, v6=False):
    ips = set(ANYCAST) | edge_list(v6)
    with cf.ThreadPoolExecutor(16) as ex:
        for s in ex.map(lambda e: doh(site, e), ECS):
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


def expand(seeds, prefix):
    out = set(seeds)
    for ip in seeds:
        if ":" not in ip:
            out |= set(hosts_of(f"{ip}/{prefix}"))
    return out


# ---------------------------------------------------------------- probing
def probe_once(ip, cfg, sni, timeout):
    t0 = time.perf_counter()
    s = socket.create_connection((ip, cfg["port"]), timeout)
    s.settimeout(timeout)
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["http/1.1"])
        c = ctx.wrap_socket(s, server_hostname=sni)
        t_tls = time.perf_counter() - t0
        c.sendall((f"GET {cfg['path']} HTTP/1.1\r\nHost: {cfg['site']}\r\n"
                   "User-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n").encode())
        data = b""
        while b"\r\n\r\n" not in data and len(data) < 8192:
            chunk = c.recv(2048)
            if not chunk:
                break
            data += chunk
        t_all = time.perf_counter() - t0
    finally:
        s.close()
    head = data.split(b"\r\n\r\n")[0].decode("latin1").lower()
    status = head.split(" ")[1] if head.startswith("http/") else "?"
    good = ("server: netlify" in head and "fwd=" in head
            and status not in ("401", "403", "429"))
    return t_tls, t_all, status, good


def probe(ip, cfg, sni, tries, timeout):
    tls, lat, ok, st = [], [], 0, "-"
    for _ in range(tries):
        try:
            a, b, st, good = probe_once(ip, cfg, sni, timeout)
            if good:
                ok += 1
                tls.append(a)
                lat.append(b)
        except Exception:
            pass
    if not ok:
        return None
    jitter = round(statistics.pstdev(lat) * 1000) if len(lat) > 1 else 0
    return {"ip": ip, "sni": sni, "ok": ok, "tries": tries, "status": st,
            "tls_ms": round(statistics.median(tls) * 1000),
            "ms": round(statistics.median(lat) * 1000), "jitter": jitter,
            "mbps": ""}


def scan(ips, cfg, sni, tries, timeout, threads):
    ips = sorted(set(ips), key=lambda x: ipaddress.ip_address(x).packed.rjust(16, b"\0"))
    print(col(f"[*] testing {len(ips)} IPs, {tries} tries each, SNI={sni}", "c"))
    res, done, t0 = [], 0, time.time()
    with cf.ThreadPoolExecutor(threads) as ex:
        futs = [ex.submit(probe, ip, cfg, sni, tries, timeout) for ip in ips]
        try:
            for f in cf.as_completed(futs):
                done += 1
                r = f.result()
                if r:
                    res.append(r)
                    print(f"  {col('✓', 'g')} {r['ip']:<16} {r['ms']:>5} ms  "
                          f"±{r['jitter']:<4} ok {r['ok']}/{r['tries']}")
                if done % 250 == 0:
                    print(col(f"  .. {done}/{len(ips)}  clean {len(res)}  "
                              f"{int(time.time() - t0)}s", "y"))
        except KeyboardInterrupt:
            print(col("\n[!] stopped, keeping what was found", "y"))
            for f in futs:
                f.cancel()
    res.sort(key=score)
    return res


def score(r):
    loss = 1 - r["ok"] / r["tries"]
    sp = float(r["mbps"] or 0)
    return (-sp, loss, r["ms"] + r["jitter"])


# ---------------------------------------------------------------- xray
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
    s.sendall(b"\x05\x01\x00")
    s.recv(2)
    hb = host.encode()
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + (443).to_bytes(2, "big"))
    r = s.recv(10)
    if len(r) < 2 or r[1] != 0:
        raise OSError("socks connect failed")
    c = ssl.create_default_context().wrap_socket(s, server_hostname=host)
    c.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
    t0, got, first = time.perf_counter(), 0, None
    while got < nbytes:
        b = c.recv(65536)
        if not b:
            break
        if first is None:
            first = time.perf_counter()
        got += len(b)
    end = time.perf_counter()
    return got, end - (first or t0)


def speed_test(xray, cfg, ip, sni, mb):
    port = random.randint(20000, 45000)
    tmp = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(xray_config(cfg, ip, sni, port), tmp)
    tmp.close()
    try:
        p = subprocess.Popen([xray, "run", "-c", tmp.name],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError as e:
        print(col(f"  ! cannot start xray: {e}", "r"))
        os.unlink(tmp.name)
        return 0.0
    try:
        time.sleep(1.5)
        n = mb * 1024 * 1024
        got, dt = socks_get(port, "speed.cloudflare.com", f"/__down?bytes={n}", n, 25)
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
    if not res:
        return res
    if not xray:
        xray = find_xray() or download_xray()
    if not xray:
        return res
    print(col(f"[*] real speed test on top {min(top, len(res))} ({mb} MB each)", "c"))
    for r in res[:top]:
        r["mbps"] = speed_test(xray, cfg, r["ip"], r["sni"], mb)
        mark = col("⚡", "g") if r["mbps"] else col("✗", "r")
        print(f"  {mark} {r['ip']:<16} {r['sni']:<28} {r['mbps']} Mbit/s")
    res.sort(key=score)
    return res


# ---------------------------------------------------------------- output
def save(res, cfg, top):
    with open(RESULTS_CSV, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["ip", "sni", "ms", "jitter", "tls_ms", "ok", "tries", "mbps"])
        for r in res:
            w.writerow([r["ip"], r["sni"], r["ms"], r["jitter"], r["tls_ms"],
                        r["ok"], r["tries"], r["mbps"]])
    best = [r for r in res if r["mbps"] != 0.0][:top]
    with open(LINKS_TXT, "w", encoding="utf-8") as f:
        for i, r in enumerate(best, 1):
            f.write(build_link(cfg, r["ip"], r["sni"],
                               f"Netlify #{i} {r['ip']} {r['ms']}ms") + "\n")
    print(col("\n=========== best ===========", "b"))
    print(f"{'#':<3}{'IP':<17}{'SNI':<28}{'ms':>6}{'±':>6}{'ok':>6}{'Mbit/s':>9}")
    for i, r in enumerate(best, 1):
        print(f"{i:<3}{r['ip']:<17}{r['sni']:<28}{r['ms']:>6}{r['jitter']:>6}"
              f"{str(r['ok']) + '/' + str(r['tries']):>6}{str(r['mbps']):>9}")
    if best:
        print(col(f"\n[✓] links  → {LINKS_TXT}", "g"))
        print(col(f"[✓] all    → {RESULTS_CSV}", "g"))
        print(col("\nbest link:", "b"))
        print(build_link(cfg, best[0]["ip"], best[0]["sni"], "Netlify best"))
    else:
        print(col("nothing clean — try Full/Deep mode, SNI scan, or another ISP", "r"))


def load_saved():
    if not os.path.isfile(RESULTS_CSV):
        return []
    out = []
    for r in csv.DictReader(open(RESULTS_CSV, encoding="utf-8")):
        for k in ("ms", "jitter", "tls_ms", "ok", "tries"):
            r[k] = int(r[k])
        r["mbps"] = float(r["mbps"]) if r["mbps"] else ""
        out.append(r)
    return out


# ---------------------------------------------------------------- modes
def ask(prompt, default=""):
    try:
        v = input(f"{prompt} " + (f"[{default}] " if default != "" else ""))
    except EOFError:
        v = ""
    return v.strip() or str(default)


def sni_scan(cfg, ips, tries, timeout, threads):
    snis = [s.format(site=cfg["site"]) for s in SNI_LIST]
    extra = ask("extra SNIs (comma separated, Enter to skip):", "")
    snis += [s.strip() for s in extra.split(",") if s.strip()]
    print(col(f"[*] SNI scan: {len(snis)} names × {len(ips)} IPs", "c"))
    jobs = [(ip, s) for ip in ips for s in snis]
    res = []
    with cf.ThreadPoolExecutor(threads) as ex:
        futs = {ex.submit(probe, ip, cfg, s, tries, timeout): (ip, s) for ip, s in jobs}
        for f in cf.as_completed(futs):
            r = f.result()
            ip, s = futs[f]
            if r:
                res.append(r)
                print(f"  {col('✓', 'g')} {s:<28} {ip:<16} {r['ms']} ms")
            else:
                print(f"  {col('✗', 'r')} {s:<28} {ip}")
    res.sort(key=score)
    return res


def run(mode, cfg, a):
    site = cfg["site"]
    tries, timeout, threads = a.tries, a.timeout, a.threads
    if mode in ("1", "2", "3", "4"):
        print(col(f"[*] finding Netlify edges for {site} from {len(ECS)} regions ...", "c"))
        seeds = discover(site, v6=mode in ("2", "3"))
        print(col(f"[*] {len(seeds)} edges: {', '.join(sorted(seeds))}", "c"))
    if mode == "1":
        res = scan(seeds, cfg, cfg["sni"], tries, timeout, threads)
    elif mode == "2":
        res = scan(expand(seeds, 24), cfg, cfg["sni"], tries, timeout, threads)
    elif mode == "3":
        ips = expand(seeds, 22)
        for r in DEEP_RANGES:
            ips |= set(hosts_of(r))
        res = scan(ips, cfg, cfg["sni"], max(tries, 5), timeout, threads)
    elif mode == "4":
        quick = scan(seeds, cfg, cfg["sni"], 2, timeout, threads)[:5]
        base = [r["ip"] for r in quick] or sorted(seeds)[:5]
        res = sni_scan(cfg, base, tries, timeout, threads)
    elif mode == "5":
        src = ask("IPs/CIDRs comma separated, or a file path:")
        items = []
        if os.path.isfile(src):
            items = [l.strip() for l in open(src) if l.strip() and not l.startswith("#")]
        else:
            items = [x.strip() for x in src.split(",") if x.strip()]
        ips = set()
        for it in items:
            try:
                ips |= set(hosts_of(it))
            except ValueError:
                print(col(f"  skip {it}", "y"))
        res = scan(ips, cfg, cfg["sni"], tries, timeout, threads)
    elif mode == "6":
        res = load_saved()
        if not res:
            print(col("no saved results yet — run a scan first", "r"))
            return
    elif mode == "7":
        ip = ask("IP:")
        sni = ask("SNI:", cfg["sni"])
        r = probe(ip, cfg, sni, 10, timeout)
        if not r:
            print(col("✗ not clean (no Netlify answer through your ISP)", "r"))
            return
        print(col(f"✓ {ip} median {r['ms']} ms ±{r['jitter']}, TLS {r['tls_ms']} ms, "
                  f"ok {r['ok']}/10", "g"))
        res = [r]
    else:
        print("unknown mode")
        return
    if res and (a.speed or mode in ("6", "7") or
                (not a.yes and ask("real speed test with xray? (y/n)", "y").lower().startswith("y"))):
        res = speed_phase(res, cfg, a.top, a.mb, a.xray)
    save(res, cfg, a.top)


def main():
    ap = argparse.ArgumentParser(description="Netlify tunnel clean IP scanner")
    ap.add_argument("--link", help="vless:// XHTTP link (else asked / DEFAULT_LINK)")
    ap.add_argument("--mode", help="1..7 (else menu)")
    ap.add_argument("--tries", type=int, default=3)
    ap.add_argument("--timeout", type=float, default=4)
    ap.add_argument("--threads", type=int, default=150)
    ap.add_argument("--top", type=int, default=10)
    ap.add_argument("--mb", type=int, default=5, help="MB per speed test")
    ap.add_argument("--xray", help="path to xray-core")
    ap.add_argument("--speed", action="store_true", help="always run speed test")
    ap.add_argument("--yes", action="store_true", help="no questions")
    a = ap.parse_args()

    print(col("\n  Netlify Tunnel Scanner\n", "b"))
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
    print(col(f"site {cfg['site']}  path {cfg['path']}  mode {cfg['mode']}", "c"))

    while True:
        mode = a.mode
        if not mode:
            print(col("\n 1) Quick   2) Full (/24)   3) Deep (/22 + ranges)", "b"))
            print(col(" 4) SNI scan   5) Custom IPs   6) Speed test saved   7) Single IP   0) Exit", "b"))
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
