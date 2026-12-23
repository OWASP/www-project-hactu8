#!/bin/zsh
# render.sh NAME... : headless-Chrome PNGs of project/NAME.dc.html into prev-NAME.png
cd "${0:A:h}"
for b in "$@"; do
python3 - $b <<'PY'
import sys
b=sys.argv[1];s=open(f'project/{b}.dc.html').read()
body=s[s.index('<div style="position: relative; width: 1920px'):s.rindex('</x-dc>')]
open(f'prev-{b}.html','w').write('<!doctype html><html><head><meta charset="utf-8"><link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600&family=Space+Grotesk:wght@600&display=swap"><style>body{margin:0}</style></head><body>'+body+'</body></html>')
PY
"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" --headless=new --disable-gpu --hide-scrollbars --window-size=1920,1080 --virtual-time-budget=3000 --screenshot=$PWD/prev-$b.png file://$PWD/prev-$b.html 2>/dev/null
done
