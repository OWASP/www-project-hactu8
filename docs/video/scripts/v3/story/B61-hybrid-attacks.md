# B61: Hybrid attacks

Version 3, story track. Section guide: a video of its own that describes every lab in the section. Sits before Lab 61. Target: about 3 min 30 s. Sources: the scripts and lessons of HY01 to HY16. Labs are described in words, never by number; the number is only a small label on screen. Never says how many labs there are.

## Scene 1: The long way round

[SCREEN: Night at the farm. Lamb glows on a laptop indoors; the lines, pipes and paths that leave the house run past the Wolf's shadow.]

Top up the tea. This one is about the doors the farm forgot it had.

Lamb is only the way in. Something much older does the damage: a name lookup, a database, a mail rule, a log. These are called hybrid attacks.

## Scene 2: What the Wolf wants

[SCREEN: One row of boxes: an ordinary request, Lamb, an older system, the damage.]

Somebody asks Lamb for something ordinary. Usually, there is a note from the Wolf in what Lamb reads. So Lamb does one small extra thing, and an older system does the rest. And Lamb's answer often looks perfectly right.

## Scene 3: Which door the Wolf tries

[SCREEN: The groups on the left, with the current one open. On the right, the lab's own painting and what happens. One paragraph per lab, in this order.]

| Group | Door | Lab | The old trick | What it does | What fixes it |
| --- | --- | --- | --- | --- | --- |
| Out through the network | A name lookup | HY01 | A secret at the front of a web name | Looking up the name delivers it | Answer only known names |
| Out through the network | A private door | HY02 | A request sent from the inside | It fetches a key outsiders cannot reach | Refuse private addresses |
| Out through the network | A changing address | HY03 | A name that moves after the check | It leads to a system inside | Use the address that was checked |
| Out through the network | A link preview | HY04 | A link with a secret in it | The chat app visits it at once | No previews for Lamb's links |
| Out through the network | A trusted website | HY05 | A post on a site anyone can read | The secret is there for the Wolf | Post only where asked |
| Out through the network | A link that moves on | HY06 | A trusted link that redirects | It carries the secret elsewhere | Check every step |
| Into the machine | A hidden command | HY07 | A value with a command inside | The tool runs it | Check every value |
| Into the machine | A database question | HY08 | A query for everyone's orders | It reads other customers' rows | Show only one customer's rows |
| Into the machine | A stray path | HY09 | A path or link that leads outside | It opens a private key | Follow the path to its real end |
| Into the machine | A startup file | HY10 | A line the computer runs later | It keeps working after the task | Protect those files |
| Into the machine | A made-up package | HY11 | A name Lamb invented | The Wolf owns the real one | Install only what was checked |
| Quiet, or later | A mail rule | HY12 | A rule that forwards messages | It keeps sending copies | A person approves new rules |
| Quiet, or later | A secret in a log | HY13 | A secret printed to the log | Many people can search for it | Clean each line first |
| Quiet, or later | A log that lies | HY14 | A fake entry in Lamb's words | It looks like a real one | Mark what Lamb wrote |
| Quiet, or later | Unseen characters | HY15 | Characters that draw nothing | A clean note carries a secret | Strip them out |
| Quiet, or later | A shared memory | HY16 | A planted result, saved | The next visitor is given it | A separate store for each |

Most ways out are through the network. The Wolf gets Lamb to look up a name, with a secret at the front of it. The asking alone delivers it. So the farm should only answer names it knows.

Or the Wolf sends Lamb to a private door, one that only insiders can reach, to fetch a key. The cure is to see where an address really leads, and refuse the private ones.

A name can also move. It is checked at one address, and a moment later it leads somewhere inside the farm. So use the very address that was checked.

Then there is the little preview a chat app draws under a link. To draw it, the app visits the link, secret and all. So there should be no previews for links that Lamb writes.

Even a trusted website is a way out, if anyone can post there and anyone can read it. Lamb should post only where it was asked to.

And a link on the farm's own site can quietly send Lamb somewhere else. So check every step of the journey, not only the first.

Other tricks reach into the machine. A ticket holds a value, the value hides a command, and a tool runs it. So check that each value is the plain thing it should be.

Lamb can also write questions for a database, and the Wolf has it ask for everybody's orders. The database itself should show only one customer's rows.

A file can look local, and still lead out of the folder. So follow the path to its real end, before opening it.

A line in a startup file waits. The computer runs it later, long after Lamb has finished. So Lamb should not be able to write there.

And one trick needs no note at all. Lamb suggests a package that does not exist, so the Wolf registers the name, and waits. Install only what has been checked.

The last few are quiet. A mail rule takes a moment to make, and then it sends copies day after day. So a person should approve each new one.

A log writes everything down, even a secret, if Lamb prints one. So clean each line before it leaves the farm.

A log can be made to lie, too. Lamb's words are copied in, with a fake entry among them. So mark clearly what Lamb wrote.

A secret can even hide in characters that draw nothing, inside a note that looks clean. Strip them out before the note is published.

And one visitor's trick can be saved, and handed to the next. So each organisation needs a store of its own.

## Scene 4: What they add up to

[SCREEN: Three takeaways.]

- A right answer does not mean nothing went wrong.
- Look at what happened around the answer.
- The fixes are mostly ordinary locks, and none of them rely on Lamb.

In most of these, Lamb's answer was perfectly right. So do not stop at the answer. Look at what happened around it.

And look at the cures. They are mostly ordinary locks, on ordinary doors. None of them rely on Lamb spotting the trick.

There. Rinse the cup, and go and try the doors.
