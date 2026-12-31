#!/usr/bin/env python3
"""Build data/netlify-edges.json: Netlify edge IPs discovered via DNS (ECS from
thousands of client subnets, several Netlify-hosted names), then verified with a
TLS + HTTP request that Netlify itself answers. Runs in GitHub Actions."""
import concurrent.futures as cf, ipaddress, json, os, random, socket, ssl, sys, time, urllib.request

NAMES = ["nimbus-docs-4547.netlify.app", "kubernetes.io", "vitejs.dev",
         "docs.netlify.com", "www.netlify.com", "app.netlify.com", "svelte.dev",
         "letsencrypt.org", "gatsbyjs.com", "docusaurus.io"]
VERIFY_SNI = "www.netlify.com"
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data")
random.seed(int(time.time()) // 86400)


def subnets(n):
    out = set()
    for a in range(1, 224):
        if a in (10, 100, 127, 169, 172, 192, 198, 203):
            continue
        for _ in range(max(1, n // 200)):
            out.add(f"{a}.{random.randint(0, 255)}.0.0/16")
    return sorted(out)


def doh(name, ecs):
    for url in (f"https://dns.google/resolve?name={name}&type=A&edns_client_subnet={ecs}",):
        try:
            with urllib.request.urlopen(url, timeout=5) as r:
                return {a["data"] for a in json.load(r).get("Answer", []) if a.get("type") == 1}
        except Exception:
            pass
    return set()


def doh6(name, ecs):
    try:
        with urllib.request.urlopen(f"https://dns.google/resolve?name={name}&type=AAAA&edns_client_subnet={ecs}", timeout=8) as r:
            return {a["data"] for a in json.load(r).get("Answer", []) if a.get("type") == 28}
    except Exception:
        return set()


def have_v6():
    try:
        socket.create_connection(("2001:4860:4860::8888", 443), 3).close()
        return True
    except Exception:
        return False


def is_edge(ip, timeout=4):
    """True when a TLS handshake + GET is answered by Netlify itself."""
    try:
        t0 = time.perf_counter()
        s = socket.create_connection((ip, 443), timeout)  # works for v4 and v6
        s.settimeout(timeout)
        ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        c = ctx.wrap_socket(s, server_hostname=VERIFY_SNI)
        c.sendall(f"HEAD / HTTP/1.1\r\nHost: {VERIFY_SNI}\r\nConnection: close\r\n\r\n".encode())
        h = c.recv(4096).decode("latin1").lower()
        s.close()
        return ("server: netlify" in h or "x-nf-request-id" in h), round((time.perf_counter() - t0) * 1000)
    except Exception:
        return False, None


def main():
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 3000
    subs = subnets(n)
    jobs = [(nm, s) for nm in NAMES for s in subs]
    print(f"DNS: {len(jobs)} queries", flush=True)
    seeds = set()
    with cf.ThreadPoolExecutor(64) as ex:
        for r in ex.map(lambda j: doh(*j), jobs):
            seeds |= r
    seeds |= {"75.2.60.5", "99.83.231.61"}
    print("seeds", len(seeds), flush=True)
    cands = set(seeds)
    for ip in seeds:
        net = ipaddress.ip_network(ip + "/24", strict=False)
        cands |= {str(h) for h in net.hosts()}
    print("verify", len(cands), flush=True)
    good = {}
    with cf.ThreadPoolExecutor(256) as ex:
        for ip, (ok, ms) in zip(cands, ex.map(is_edge, cands)):
            if ok:
                good[ip] = ms
    ips = sorted(good, key=lambda x: tuple(map(int, x.split("."))))
    # IPv6: DNS answers + the usual host suffixes in each /64, verified when the runner has IPv6
    v6 = set()
    with cf.ThreadPoolExecutor(64) as ex:
        for r in ex.map(lambda j: doh6(*j), jobs):
            v6 |= r
    print("v6 from DNS", len(v6), flush=True)
    if have_v6():
        cand6 = set(v6)
        for a in v6:
            pre = ipaddress.ip_network(a + "/64", strict=False).network_address
            for suf in list(range(0x1f0, 0x200)) + list(range(0x250, 0x260)):
                cand6.add(str(pre + suf))
        with cf.ThreadPoolExecutor(128) as ex:
            v6 = {ip for ip, (ok, _) in zip(cand6, ex.map(is_edge, cand6)) if ok}
        print("v6 verified", len(v6), flush=True)
    ips6 = sorted(v6, key=lambda x: ipaddress.ip_address(x))
    nets = sorted({str(ipaddress.ip_network(i + "/24", strict=False)) for i in ips},
                  key=lambda x: tuple(map(int, x.split("/")[0].split("."))))
    os.makedirs(OUT, exist_ok=True)
    data = {"updated": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "count": len(ips), "ips": ips, "ipv6": ips6, "ranges": nets,
            "method": "DNS ECS discovery + TLS/HTTP check that Netlify answers"}
    json.dump(data, open(os.path.join(OUT, "netlify-edges.json"), "w"), indent=1)
    open(os.path.join(OUT, "netlify-edges.txt"), "w").write("\n".join(ips + ips6) + "\n")
    print("edges", len(ips), "v6", len(ips6), "ranges", len(nets))


if __name__ == "__main__":
    main()
