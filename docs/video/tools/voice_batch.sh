#!/bin/sh
# Render the voice-over for each script named, one build per episode, so one failure does not stop the rest.
# Finished paragraphs are cached, so running it again only does what is missing.
cd "$(dirname "$0")/../../.." || exit 1
for f in "$@"; do
  python3 docs/video/tools/build_video.py --voice-only "$f" >/dev/null 2>&1 && echo "ok   $f" || echo "FAIL $f"
done
echo "ALL DONE"
