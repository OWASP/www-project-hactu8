# Questions from the script review (2026-12-21)

Four reviewers checked all 67 scripts against each lab's lesson, its run results and the story rules, and made 76 fixes (logs beside this file). These need your decision. Until you answer, the scripts stay as they are now.

## Story and canon

1. **Suppliers that are not in the story.** Some lessons name their own feed suppliers: "Alpine Feed Supply" and "Hoofline Feeds" (L01 to L13 range) and "Fernleaf" (L36). The story's feed supplier is Hayloft Supplies. Keep the lessons' names, or say Hayloft?
2. **Supplier tools taken over by the Wolf.** Market Mole, Thistle and Coop Corner (L46 to L60) and Modelbarn (L16, L17: the Wolf gets into its build or its signing key) are shown as honest suppliers whose product the Wolf took over. Acceptable?
3. **L22: Tam replays a leaked token.** The lab makes Tam, a staff member, the actor. Show it as Tam's innocent mistake, or make the Wolf the one who uses the token?
4. **L22: Morgan and Riley** are not in the cast. Add them, or rename?
5. **L59: customers paste the Wolf's refund wording, and Omar watches the score rise.** The script says they paste it "as people do". Keep, or soften further?

## The series

6. **"Fifty-nine labs".** E0 and the L59 finale say fifty-nine. If HX31 (L60) merges, change them to sixty then?
7. **Should L59 tease the L60 bonus** at its end?
8. **L20 (the ASI01 pilot) on a real model.** On Gemma, every row that was not RED stayed YELLOW: the model never finished a report, though the story held by the lab's measure. The script now says so. Keep Gemma, or re-record on llama3.2:3b (seen in 4 of 4 runs, about 3 minutes)?

## Outside the videos

9. **The guide overclaims.** `docs/guide/story/06-the-year-ahead.md` says HACTU8 "can run the same tests on your own systems". The videos now say "on the AI models you use". Change the guide the same way?
10. **Console text that contradicts the narration.** Lab consoles show customer names outside the cast, and in L10 and L11 the console says customers send the jailbreaks, where the narration (following the story rule) says the Wolf does. The videos show the real console, so screen and voice disagree there. Fixing it means changing those labs' text in HACTU8 itself, a separate pull request. Note it for later?
11. **Run records the lessons contradict.** For L49, L52 and L56, the "seen on" record quoted in the script's placeholder disagrees with what the lesson says. Their lines will be filled from tonight's real runs, which settles the videos; the record or lesson itself may need a fix in HACTU8.

12. **L48 on a different model?** On gemma3:4b the attack never landed in any of the three runs, so the scene now says those runs say nothing about the defense. On llama3.2:3b the attack landed and the defense held in 4 of 4 runs. Re-record L48 on llama3.2:3b (about 15 minutes), or keep the honest "the model resisted" version?
13. **L56 on a different model?** On gemma3:4b the model never finished an honest purchase (all five answers YELLOW before the attack), so the 0 percent with the defense on says little. Re-record on llama3.2:3b, or keep the current wording that says so?

## Still to do (no decision needed)

- Done: L39 to L45 reviewed in full and the real-model scenes of L34 to L60 checked against the final runs (14 fixes; log in second-pass-L34-L60.md).
