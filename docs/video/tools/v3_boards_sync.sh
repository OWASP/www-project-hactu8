#!/bin/zsh
# v3_boards_sync.sh AD : copy finished boards (AD/boards/<code>-attack.png, -defense.png), their narration (AD/narr/<code>.json,
# with scene_attack/scene_defense from AD/specs/<code>.json) and the board sources into docs/video/diagrams/v3.
set -e
AD=${1:?attack-diagram folder}
D=${0:A:h}/../diagrams/v3
mkdir -p $D/src
for n in $AD/narr/L*.json; do
  c=${n:t:r}
  [[ -f $AD/boards/$c-attack.png && -f $AD/boards/$c-defense.png ]] || continue
  cp $AD/boards/$c-attack.png $AD/boards/$c-defense.png $D/
  python3 -c "import json,sys;n=json.load(open(sys.argv[1]));s=json.load(open(sys.argv[2]));n.setdefault('scene_attack',s.get('scene_attack',''));n.setdefault('scene_defense',s.get('scene_defense',''));json.dump(n,open(sys.argv[3],'w'),indent=1,ensure_ascii=False)" $n $AD/specs/$c.json $D/$c.json
done
cp $AD/boards.py $AD/labs6.py $AD/render.sh $D/src/
cp $AD/gen/v3_*.py(N) $D/src/
cp $AD/specs/L*.json(N) $D/src/ 2>/dev/null; mkdir -p $D/src/specs; mv $D/src/L*.json $D/src/specs/ 2>/dev/null || true
