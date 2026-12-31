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

> **مهم:** دامنه‌ی `*.netlify.app` در ایران فیلتر است. در کانفیگ، `sni` را یکی از دامنه‌های سفیدِ میزبانی‌شده روی نتلیفای بگذارید (`kubernetes.io`، `letsencrypt.org`، `vitejs.dev`، `gatsbyjs.com`، `www.netlify.com`) و `host` را دامنه‌ی سایت خودتان؛ نتلیفای با هر SNI خودش، درخواست را به سایت شما می‌دهد. کلاینت باید هسته‌ی Xray نسخه‌ی 26.2.6 یا جدیدتر داشته باشد (v2rayNG به‌روز)، وگرنه تنظیمات پدینگ نادیده گرفته می‌شود و نتلیفای 429 می‌دهد.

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

## اسکنر IP تمیز

`scanner/netlify_scan.py` فقط پایتون ۳ لازم دارد (ویندوز، لینوکس، مک، Termux). اجرا کنید و لینک vless خودتان را بدهید:

```bash
python3 scanner/netlify_scan.py
```

حالت‌ها:

1. **سریع**: لبه‌های نتلیفای مخصوص سایت شما (DNS از ۳۶ منطقه) + IPهای anycast
2. **کامل**: سریع + همه‌ی /24 اطراف هر لبه
3. **عمیق**: /22 اطراف هر لبه + رنج‌های شناخته‌شده‌ی نتلیفای، ۵ بار تست هر IP
4. **اسکن SNI**: کدام SNI (دامنه‌های میزبانی‌شده روی نتلیفای) از ISP شما رد می‌شود؛ نتلیفای با هر SNI، Host سایت شما را سرو می‌کند
5. **دلخواه**: IP یا CIDR یا فایل خودتان
6. **تست سرعت** روی نتایج ذخیره‌شده
7. **تک IP** با ۱۰ بار تست

IP وقتی «تمیز» حساب می‌شود که TLS برقرار شود، جواب از نتلیفای بیاید و لبه درخواست را تا سرور شما برساند. بعد از اسکن، xray-core خودکار دانلود می‌شود و سرعت واقعی از داخل تونل گرفته می‌شود. خروجی: `netlify_best_links.txt` (لینک‌های آماده با بهترین IP) و `netlify_results.csv`. حتماً از همان اینترنتی اجرا کنید که استفاده می‌کنید.

اجرای بی‌سؤال: `python3 scanner/netlify_scan.py --link "vless://..." --mode 2 --yes --speed`

### نسخه‌ی مرورگر (گوشی)

بدون نصب چیزی، روی مرورگر گوشی: https://amirjam000.github.io/Netlify-tunnel/scanner/ (یا فایل `scanner/index.html` را دانلود و باز کنید). کانفیگ را بچسبانید، حالت سریع/کامل/عمیق/دلخواه را بزنید؛ لیست IPها به ترتیب کیفیت، پینگ یا پایداری با لینک آماده می‌آید. مرورگر سرعت داخل تونل و SNI را نمی‌تواند تست کند؛ برای آن نسخه‌ی پایتون را اجرا کنید.

### منبع IPها

`data/netlify-edges.json` و `data/netlify-edges.txt` هر ۶ ساعت با GitHub Actions به‌روز می‌شوند (`tools/update_edges.py`): لبه‌های نتلیفای با DNS از هزاران زیرشبکه‌ی کلاینت (ECS) برای چند دامنه‌ی میزبانی‌شده روی نتلیفای پیدا می‌شوند، همسایه‌های /24 هم چک می‌شوند و فقط IPی می‌ماند که خود نتلیفای جواب TLS و HTTP آن را بدهد. IPv6 هم دارد. هر دو اسکنر اول همین لیست را می‌خوانند. نتلیفای رنج عمومی منتشر نمی‌کند و تعداد لبه‌هایش کم است، پس IP تمیز بیشتر از ترکیب این لبه‌ها، IPv6 و SNIهای مختلف به دست می‌آید.

## کانفیگ Auto

مثل ریپوی جی‌کور، یک کانفیگ Auto بسازید که از یک لینک شما ده‌ها مسیر می‌سازد (هر لبه‌ی نتلیفای × هر SNI سفید) و Xray خودش سالم‌ترین و سریع‌ترین را برمی‌دارد:

```bash
python3 tools/make_auto.py "vless://...لینک خودتان..." > auto.json
python3 tools/make_auto.py link.txt --ips 75.2.60.5,99.83.231.61 --snis kubernetes.io,vuejs.org > auto.json
```

`auto.json` را در v2rayNG از کلیپ‌بورد یا فایل وارد کنید. IPهای بهترین را از اسکنر بدهید (`--ips`). کلاینت باید Xray 26.2.6 به بالا داشته باشد.

## ترکیب با Auto

با [`make_auto.py`](https://github.com/Amirjam000/Gcore-tunnel/blob/main/tools/make_auto.py) در ریپوی جی‌کور می‌شود لینک‌های جی‌کور و این خروجی را در یک کانفیگ Balancer گذاشت تا کلاینت هر بار سریع‌ترین مسیر را بردارد.

## محدودیت‌ها

- سهمیه‌ی پلن رایگان نتلیفای (درخواست‌ها و پهنای باند) را در داشبورد خودتان ببینید.
- فقط TCP؛ UDP/QUIC از این مسیر رد نمی‌شود.
- استفاده‌ی مسئولانه: قوانین Netlify را رعایت کنید.

## کپی‌رایت

نویسنده: **Amirjam000** · مجوز MIT.
کپی یا انتشار مجدد بدون ذکر منبع، سرقت و حرام است.
