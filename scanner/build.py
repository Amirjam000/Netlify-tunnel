import base64,json,sys
src=open('index.src.html',encoding='utf-8').read()
f=lambda p: base64.b64encode(open(p,'rb').read()).decode()
sample=sys.argv[2] if len(sys.argv)>2 else 'vless://YOUR-UUID@yoursite.netlify.app:443?encryption=none&security=tls&sni=yoursite.netlify.app&fp=chrome&alpn=h2%2Chttp%2F1.1&type=xhttp&host=yoursite.netlify.app&path=%2FYOUR-PATH%2Fx000&mode=packet-up#Netlify'
out=src.replace('__FONT_R__',f('/workspace/work/srv/cdn2/web/fonts/Vazirmatn-Regular.woff2')).replace('__FONT_B__',f('/workspace/work/srv/cdn2/web/fonts/Vazirmatn-Bold.woff2')).replace('__SAMPLE__',json.dumps(sample))
open(sys.argv[1],'w',encoding='utf-8').write(out)
