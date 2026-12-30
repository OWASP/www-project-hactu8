HACTU8 video series, version 3: files for the OWASP HACTU8 YouTube channel

Version 3 has two versions of the series:
- Story Mode (story and labs): the story of Big Field (Lamb the AI assistant, the Wolf at the edge of the field) and a lab
  episode for each exercise, in learning-path order.
- Lab Mode: the same labs without the story, grouped by section: the two OWASP lists, the gateway labs
  (AGX), the HX labs by topic, then the hybrid attacks (HY).
Every lab episode in both versions now shows two diagrams: the anatomy of the attack, and where the defenses act.

All videos go up as UNLISTED first, for review. Nothing goes public until that is agreed.

TO WATCH AND REVIEW THE VIDEOS (Windows)
1. Download this whole folder from Google Drive and unzip it if Drive zips it. The review page cannot run
   inside Google Drive itself.
2. Double-click "Start review page". Your browser opens the review page, which plays the videos from this folder.
   It needs Python (free from python.org; on install, tick "Add python.exe to PATH"). Without Python the
   page still opens, but skipping through a video may not work.
3. At the top of the page, switch between "Story Mode" and "Lab Mode". Each lab links to its twin in the other version.
   Watch, tick Watched (it ticks itself when you reach the end), and read scripts with Read script > Mark reviewed.
   Notes go in the box under each video. Your marks stay in your own browser; use "Copy my marks and notes"
   at the bottom of the page to send them back.
4. When you are done, double-click "Stop review page".
The page is only reachable from your own computer (it listens on 127.0.0.1:8765).

WHAT IS HERE
- Whimsical/: the Story Mode videos (.mp4, 1920x1080): the story episodes, how a lab works (07), and then the labs
  (Lab 01 onwards).
- No fluff/: the Lab Mode videos: how a lab works (00), then one per lab, named by its number, e.g.
  "LLM01 - Prompt Injection (no fluff)".
- For each video, with the same name:
  .jpg          its thumbnail (1280x720)
  .srt          its English captions
  .youtube.txt  its title, playlist, description (with chapter times), tags, audience and upload order
- Whimsical/upload-list.csv and No fluff/upload-list.csv: every video of that version in upload order, with
  its title, playlist, captions and thumbnail.
- HACTU8 review page.html, captions/, review_server.py, Start review page.bat, Stop review page.bat: the review page.
- youtube_publish.py: the upload helper (below).

WHAT NEEDS UPDATING ON YOUTUBE
Open the review page and choose YouTube at the top. It lists each video as Replace (an old version is on YouTube),
Fix details (description, tags, captions...), Not public, or Up to date, as of the last check. To check the channel
again (needs Python and ffmpeg, no sign-in; a few minutes), run this in this folder and reload the page:
   python3 youtube_check.py
The same check refreshes youtube-tracker.csv, where the reviewer and the uploader follow each other's progress.
It has one row per video, and next_step says whose turn it is, as of the last check.
- Reviewer: set review to "reviewed" or "needs changes", and fill in reviewed_on and review_notes.
- Uploader: upload videos whose review is "reviewed". Then set upload to "uploaded", and fill in uploaded_on and
  upload_notes. The check cannot see an unlisted video, so paste its link in the youtube column.
- A check keeps all of that. Only when a video is rebuilt does "reviewed" become "review again" and "uploaded"
  become "upload again". It rewrites the other columns.
- Work from one shared copy, one person in it at a time. Close it before a check, and save it as "CSV UTF-8".

SECTION VIDEOS
- The files named "Section - ..." describe every lab in their section. The two versions group some labs differently,
  so most of their section videos have different names.
  Each one goes at the start of its section's playlist. The upload lists already put it there.

BEFORE UPLOADING (channel owner, once)
- Verify the channel: YouTube Studio > Settings > Channel > Feature eligibility. Custom thumbnails need this.

FOR EACH VIDEO
- Upload the .mp4, set Visibility to Unlisted.
- Title, description and tags: copy them from its .youtube.txt.
- Thumbnail: its .jpg. Subtitles: its .srt, English, "With timing".
- Audience: not made for kids.
- Altered or synthetic content: Yes (the narration voice and the illustrations are AI-generated; the description says so).
- Playlist: as named in its .youtube.txt.

THE QUICKER WAY: STUDIO BULK UPLOAD, THEN THE SCRIPT
youtube_publish.py (in this folder) fills in every title, description, tag, thumbnail, caption and playlist
through the YouTube API and sets each video to unlisted. It needs Python 3.9 or later and nothing else, and
someone with the Owner role on the channel, or a manager of its Brand Account, to sign in.
Run it once for each version, naming its folder with --folder.

1. Upload the videos in YouTube Studio (Create > Upload videos, up to 15 at a time). Leave them Private and
   leave each title as the file name; the script finds them by that name. Skip the held-back videos.
2. Once only: a Google Cloud sign-in for the script.
   - console.cloud.google.com: create a project, then APIs & Services > Library > "YouTube Data API v3" > Enable.
   - APIs & Services > OAuth consent screen: External; add your own Google account as a test user.
   - APIs & Services > Credentials > Create credentials > OAuth client ID > Desktop app. Download the JSON file.
3. In a terminal, in this folder:
     python3 youtube_publish.py auth --client <the downloaded client_secret_....json>
   A browser opens: sign in with the account that manages the channel and choose the HACTU8 channel.
   The sign-in is kept on your computer (macOS Keychain, or a private file in your settings folder),
   never in this folder. You can delete the downloaded JSON file afterwards.
4. See what it will do, changing nothing:
     python3 youtube_publish.py apply --folder Whimsical
     python3 youtube_publish.py apply --folder "No fluff"
5. Do it: the same commands with --go at the end.
   It changes nothing that is public. YouTube allows about 15 videos' worth of these changes a day, so it
   pauses when the day's allowance is used and tells you; run the same command the next day and it carries
   on where it stopped. Ctrl-C is safe at any time. With --wait-for-quota it waits and carries on by itself.
6. Check progress any time:
     python3 youtube_publish.py status --folder Whimsical
   It keeps its progress in youtube-state.json in each version's folder; please send those files back when
   done, so the review page can play the videos from YouTube.

Going public later is a separate command (publish), only once the review is agreed.

If you upload by hand instead, please send back each video's link (youtu.be/...) once it is up, so the review page can play it.
