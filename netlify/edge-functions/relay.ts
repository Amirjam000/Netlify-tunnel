// Netlify-tunnel — Edge relay for Xray XHTTP (packet-up)
// Copyright (c) 2026 Amirjam000 — https://github.com/Amirjam000/Netlify-tunnel
// Set ORIGIN to your own server (HTTPS, valid certificate) and PATH_PREFIX to the
// XHTTP path prefix your nginx/Xray serves. Nothing else needs to change.
const ORIGIN = Netlify.env.get("ORIGIN") ?? "https://YOUR-SERVER-DOMAIN-OR-IP";

const DROP = ["host", "connection", "x-forwarded-for", "x-nf-client-connection-ip",
  "x-nf-request-id", "x-nf-geo", "x-nf-account-id", "x-nf-site-id", "x-nf-deploy-id", "x-country"];

export default async (req: Request) => {
  const u = new URL(req.url);
  const h = new Headers(req.headers);
  for (const k of DROP) h.delete(k);
  const init: RequestInit = { method: req.method, headers: h, redirect: "manual" };
  if (req.method !== "GET" && req.method !== "HEAD") {
    (init as any).body = req.body;
    (init as any).duplex = "half";
  }
  const r = await fetch(ORIGIN + u.pathname + u.search, init);
  const oh = new Headers(r.headers);
  oh.set("cache-control", "no-store");
  oh.set("x-accel-buffering", "no");
  return new Response(r.body, { status: r.status, headers: oh });
};

// Change "/xh/*" to your own secret path prefix (must match the client and server).
export const config = { path: "/xh/*", cache: "manual" };
