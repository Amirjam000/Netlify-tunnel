# Netlify-tunnel

تانل XHTTP روی **Edge Functions نتلیفای**؛ ترافیک کاربر به دامنه‌ی `*.netlify.app` می‌رود و نتلیفای آن را به سرور شما می‌رساند.
روش کاملاً رایگان است و جدا از [Gcore-tunnel](https://github.com/Amirjam000/Gcore-tunnel) کار می‌کند؛ می‌شود هر دو را با هم در یک کانفیگ Auto گذاشت.

> English version: [README_EN.md](README_EN.md)

## چطور کار می‌کند

```
کلاینت (v2rayNG / Hiddify / Xray)
   │  VLESS + XHTTP (packet-up) + TLS  →  YOUR-SITE.netlify.app
   ▼
Netlify Edge Function  (netlify/edge-functions/relay.ts)
   │  HTTPS  →  ORIGIN
   ▼
nginx روی سرور شما  →  Xray inbound (XHTTP)
```

## نکته‌ی مهم (چرا کانفیگ‌های معمولی کار نمی‌کنند)

نتلیفای به درخواستی که `x_padding` در هدر **Referer** دارد جواب **429** می‌دهد. Xray به‌صورت پیش‌فرض پدینگ XHTTP را همان‌جا می‌گذارد، پس کانفیگ XHTTP معمولی پشت نتلیفای وصل نمی‌شود.
راه‌حل: پدینگ را به **کوئری URL** ببرید (سرور لازم نیست عوض شود):

```json
"xhttpSettings": {
  "path": "/xh/x000",
  "host": "YOUR-SITE.netlify.app",
  "mode": "packet-up",
  "xPaddingObfsMode": true,
  "xPaddingPlacement": "query",
  "xPaddingKey": "x_padding"
}
```

این کلیدها در هسته‌های جدید Xray (نسخه‌ی ۲۶ به بعد) هستند. WebSocket روی Edge Functions نتلیفای کار نمی‌کند؛ فقط XHTTP حالت `packet-up`.

## پیش‌نیازها

- سرور لینوکسی بیرون از ایران با nginx و گواهی HTTPS معتبر (دامنه یا IP؛ Let's Encrypt کافی است)
- Xray-core روی سرور
- حساب رایگان نتلیفای (ثبت‌نام با ایمیل)
- یک کلاینت با هسته‌ی Xray جدید (v2rayNG، Hiddify، Streisand و…)

## نصب (۷ قدم)

1. **سرور:** اینباند [`client/server-inbound.json`](client/server-inbound.json) را به Xray اضافه کنید (UUID و مسیر خودتان).
2. **nginx:** بلاک [`docs/nginx-location.conf`](docs/nginx-location.conf) را داخل `server` پورت 443 بگذارید و `nginx -s reload` بزنید.
3. این ریپو را **Fork** کنید و در `netlify/edge-functions/relay.ts` مسیر `"/xh/*"` را به پیشوند مخفی خودتان تغییر دهید.
4. در نتلیفای: **Add new project → Import an existing project → GitHub** و فورک خودتان را انتخاب کنید (Build command خالی، Publish directory: `public`).
5. **Project configuration → Environment variables:** متغیر `ORIGIN` را بسازید، مثلاً `https://your-server.example.com`.
6. **Project configuration → Access & security → Visitor access** را روی **None** بگذارید (اگر روشن باشد همه‌چیز 401 می‌شود). بعد یک‌بار **Trigger deploy** بزنید.
7. **کلاینت:** [`client/xhttp-netlify.json`](client/xhttp-netlify.json) را با دامنه‌ی سایت و UUID خودتان پر کنید و ایمپورت کنید.

روش جایگزین بدون گیت‌هاب:

```bash
npm i -g netlify-cli
netlify login
netlify deploy --prod --dir public
```

## تست سریع

```bash
curl -s -o /dev/null -w "%{http_code}\n" -X POST --data x https://YOUR-SITE.netlify.app/xh/x000/00000000-0000-0000-0000-000000000000/0
```

جواب `400` یعنی درخواست به Xray سرور رسیده (درست است). `401` یعنی Visitor access روشن است، `429` یعنی پدینگ هنوز در Referer است، `502` یعنی `ORIGIN` اشتباه است.

## ترکیب با Auto

با [`make_auto.py`](https://github.com/Amirjam000/Gcore-tunnel/blob/main/tools/make_auto.py) در ریپوی جی‌کور می‌شود لینک‌های جی‌کور و این خروجی را در یک کانفیگ Balancer گذاشت تا کلاینت هر بار سریع‌ترین مسیر را بردارد.

## محدودیت‌ها

- سهمیه‌ی پلن رایگان نتلیفای (درخواست‌ها و پهنای باند) را در داشبورد خودتان ببینید.
- فقط TCP؛ UDP/QUIC از این مسیر رد نمی‌شود.
- استفاده‌ی مسئولانه: قوانین Netlify را رعایت کنید.

## کپی‌رایت

نویسنده: **Amirjam000** · مجوز MIT.
کپی یا انتشار مجدد بدون ذکر منبع، سرقت و حرام است.
