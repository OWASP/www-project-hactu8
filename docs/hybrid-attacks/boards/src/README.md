# Board sources

The hybrid-attack boards use the same helper as the video boards (`boards.py`, copied from the video branch's `docs/video/diagrams/v3/src`).

To redraw them:

```sh
cd docs/hybrid-attacks/boards/src
for f in gen/hy_*.py; do python3 "$f"; done        # writes project/HYnn-Attack.dc.html and -Defense.dc.html
./render.sh $(ls project | sed 's/\.dc\.html//')   # headless Chrome: prev-HYnn-Attack.png ...
```

Then copy `prev-HYnn-Attack.png` to `../HYnn-attack.png` and `prev-HYnn-Defense.png` to `../HYnn-defense.png`. `project/` and `prev-*` are build output and are not committed.
