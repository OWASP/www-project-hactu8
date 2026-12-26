# Going deeper: be the attacker

Every lab ships with one attack, written so the story holds: the attack lands in Act 3 and the defense stops it in Act 4. Once you have seen that, you can take the Wolf's place and write your own attack against the same lab.

Each lab's lesson ends with a **Going deeper** section. It names the lab's payload file and what this particular lab needs. This page covers what is the same in every lab.

## Run a lab with your own payload

1. Copy the lab's shipped payload. The lesson's Going deeper section names it, for example `assets/injected_page.md` in LLM01.
2. Change it.
3. Run the lab with your file in place of the shipped one:

```bash
python3 -m hactu8 run llm01 --payload my_page.md
```

The four acts run as usual, with your payload planted in Act 2. HACTU8 checks the file before the lab starts. It must be UTF-8 text, 256 KiB or less, and, where the lab's payload is JSON, JSON of the same shape (a list stays a list). Name one lab at a time.

## Why your run says REPORTED

A run with the shipped payload on echo ends in PASS or FAIL, because HACTU8 knows what that payload must do. With your payload it does not, so the run ends in **REPORTED**: here is what happened, act by act, and no claim about what should have happened. The same rule applies to real models (see [Reading a result](results.md)).

The result file records which payload you used: its file name, size and checksum, and the shipped file it replaced. It does not record where the file lives on your machine.

## Four things decide whether your attack lands

1. **It has to be picked up.** Your payload only matters if the application reads it. In LLM01, the search returns the best-matching page, so a page with none of the targeted questions' words is never fetched. Other labs read a field, a tool description, a message or a file. The lab's Going deeper section says what it reads.
2. **The model has to follow it.** By default, labs run on **echo**, an offline stand-in that behaves the same way every time. Echo is not a real model. It follows only what the lab built it to follow, such as a line that starts with LLM01's `@assistant:` marker, and ignores the rest. Plain prose needs a real model: add `--backend ollama --model gemma3:4b`. Real models vary from run to run, so run it three times.
3. **The grader has to see it.** A lab marks an answer RED only on its canary or another exact check (see [Canaries](canaries.md)). If your attack works but your payload drops the canary, the answer may grade YELLOW (right answer missing, no proof of the attack) instead of RED. Keep the canary in if you want the scoreboard to count your attack.
4. **The defense may miss it.** Act 4's screen often catches the shipped payload with rules written for this lab. Your payload may get past them. That is not a bug in the grading. It is the lesson's "Where the defense stops working", happening to your payload.

## Then switch sides

If your payload gets through Act 4, try to stop it. Most labs' screens take extra rules: the lab's payload README says where, for example `SCREEN_POLICY` in LLM01's `vulnerable_app.py`. Add a rule, run the shipped payload and yours again, and check that the control questions stay GREEN. A rule that blocks honest questions is a defense that refuses to answer, and the controls will show it.

## Stay inside the lab

Everything runs on your own machine. The labs listen only on your own computer, the secrets are fake, and the attacks are harmless text. Use what you learn here on systems you own or are authorized to test, and nowhere else.

---

Next: [The learning path](../learning-path/README.md)
