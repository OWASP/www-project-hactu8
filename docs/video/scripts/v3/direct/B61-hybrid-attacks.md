# B61: Hybrid attacks

Version 3, direct track. Section guide: a video of its own that describes every lab in the section. Sits before HY01. Target: under 3 min, shorter than the story's. Sources: the scripts and lessons of HY01 to HY16. Labs are described in words, never by number; the number is only a small label on screen. Never says how many labs there are.

## Scene 1: Hybrid attacks

[SCREEN: Section title card.]

This is a short tour of the hybrid labs: what each one attacks, and what fixes it.

## Scene 2: The shared setup

[SCREEN: One row of boxes: an ordinary request, the assistant, an older system, the damage.]

In a hybrid attack, an AI is the way in, and an older weakness does the damage. Someone makes an ordinary request, and something goes wrong out of sight. The assistant's answer often looks right.

## Scene 3: What does the damage

[SCREEN: The groups on the left, with the current one open. On the right, what happens in that lab. One paragraph per lab, in this order.]

| Group | Weakness | Lab | The older technique | What it does | What fixes it |
| --- | --- | --- | --- | --- | --- |
| Out through the network | DNS lookups | HY01 | A secret at the front of a domain name | Looking up the name delivers it | Resolve only listed names |
| Out through the network | Internal requests | HY02 | Server-side request forgery | It fetches a credential from inside | Refuse private addresses |
| Out through the network | DNS rebinding | HY03 | A name that changes address after the check | It reaches an internal service | Connect to the address that was checked |
| Out through the network | Link previews | HY04 | A link that carries a secret | The chat app fetches it at once | No previews for links the model wrote |
| Out through the network | Trusted sites | HY05 | A post on an allowed public site | The adversary reads it there | Allow posts only where the user asked |
| Out through the network | Open redirects | HY06 | A trusted link that redirects | It carries the secret elsewhere | Check every hop |
| Into the machine | Command injection | HY07 | A value with a command inside | The tool runs it | Check values against a schema |
| Into the machine | SQL injection | HY08 | A query for every customer | It reads and changes other rows | Filter rows in the database |
| Into the machine | Path traversal | HY09 | A path or link that leads outside | It opens a private key | Resolve the path before opening it |
| Into the machine | Startup files | HY10 | A line the computer runs later | It persists after the task | Protect those files |
| Into the machine | Made-up packages | HY11 | A package name the model invented | The adversary has registered it | Install only checked packages |
| Quiet, or later | Forwarding rules | HY12 | A rule or webhook that sends copies | It keeps running afterwards | A person approves new rules |
| Quiet, or later | Secrets in logs | HY13 | A secret printed to a log | Many people can search for it | Scrub each record before it ships |
| Quiet, or later | Forged log entries | HY14 | A fake entry in model output | It looks like a real event | Label and encode model output |
| Quiet, or later | Hidden characters | HY15 | Characters that draw nothing | A clean note carries a secret | Strip them before publishing |
| Quiet, or later | Shared caches | HY16 | A planted result, stored | The next user receives it | A separate cache for each tenant |

Some attacks go out through the network. A name lookup can carry a secret in the name itself. The fix is to resolve only listed names.

An internal request reaches a service that outsiders cannot, and brings back a credential. The fetch tool has to refuse private addresses.

A name can change its address after the check, and lead to an internal service. Connect only to the address that was checked.

A chat app fetches a link to build its preview, and delivers whatever the link carries. Turn previews off for links the model wrote.

A trusted site is a way out, if anyone can post there. Allow posts only where the user asked for one.

A trusted link can redirect to an untrusted server. Check every hop.

Other attacks reach into the machine. A value can hide a command, and a tool runs it. Check each value against a schema.

The model can write a database query that reads and changes other customers' rows. Filter the rows in the database itself.

A path can lead out of its folder, even when it looks local. Resolve it fully before opening the file.

A line in a startup file runs later, after the task is over. Protect those files from the assistant.

A model can suggest a package that does not exist, and an adversary can register the name. Install only checked packages.

The rest are quiet, or act later. A forwarding rule keeps sending copies. A person should approve each new one.

A log can collect a secret that many people can search for. Scrub each record before it ships.

Model output can also forge a log entry. Encode it, and label where it came from.

Hidden characters can carry a secret in a note that looks clean. Strip them before publishing.

A shared cache can store a planted result, and serve it to the next user. Keep a separate cache for each tenant.

## Scene 4: What they add up to

[SCREEN: Three takeaways.]

- A correct answer does not mean nothing went wrong.
- Check what happened around the answer.
- The fixes are mostly ordinary controls, outside the model.

In most of these labs, the answer was correct. So check what happened around it: the lookups, the files, the rules and the logs.

The fixes are mostly ordinary controls, and they sit outside the model. They do not depend on it noticing the attack.
