# B84: Attacks on models and training data

Version 3, direct track. Section guide: a video of its own that describes every lab in the section. Sits before HX07. Shorter than the story's. Sources: the scripts and lessons of its labs. Labs are described in words, never by number; the number is only a small label on screen. Never says how many labs there are.

## Scene 1: Attacks on models and training data

[SCREEN: Section title card. Subtitle: What can be taken from a model, or planted in it.]

This is a short tour of the labs on models and training data: what each one attacks, and what fixes it.

## Scene 2: The shared setup

[SCREEN: One row of boxes, and the line below them.]

| Box | Line | Lit |
| --- | --- | --- |
| Training data | Labels, records, lessons |  |
| The model | A file from somewhere | yes |
| Its interface | Scores, answers, numbers |  |
| The adversary | At any of these points |  |
| = | A model can be attacked before, during and after training. | |

A model is trained on data, delivered as a file, and used through an interface. Each of those is a point of attack. Several of these labs have no language model in them at all.

## Scene 3: The attacks

[SCREEN: The labs in groups on the left. On the right, the lab being described. One paragraph per lab, in this order.]

| Group | Name | Lab | The technique | What it does | What fixes it |
| --- | --- | --- | --- | --- | --- |
| Taking from a model | Embedding inversion | HX07 | Turning numbers back into text | Private notes are rebuilt | Never release the raw numbers |
| Taking from a model | Membership inference | HX09 | Measuring how familiar a record is | It shows who was in the data | Remove personal data before training |
| Taking from a model | Model extraction | HX10 | Many questions to its interface | The answers rebuild the model | Return less, and limit queries |
| Tampering with it | Training data poisoning | HX19 | False labels in the feedback | The filter learns to pass spam | Weigh the source, compare versions |
| Tampering with it | Model backdoors | HX20 | A trigger hidden in training | One rare code means approve | Accept only the supplier's signature |
| Tampering with it | Model file tampering | HX27 | Changed templates and settings | The weights still match | Check the whole file and signature |
| Tampering with it | Learned-change poisoning | HX31 | Advice planted in its daily work | It becomes a standing rule | A person approves new powers |
| Working against it | Adversarial examples | HX18 | Changes too small to notice | An intact parcel is refunded | Cross-check with a different model |
| Working against it | Reasoning slowdown | HX29 | Puzzles left where it reads | It thinks for longer, and costs more | Set effort from the user's question |

Some attacks take something out. Embedding inversion turns a search index's numbers back into text. Never release the raw numbers.

Membership inference shows whether a record was in the training data. Remove personal data before training, and do not expose the scores.

Model extraction rebuilds a model from its answers. Return only what is needed, and limit the queries.

Others put something in. Training data poisoning teaches a model false labels. Weigh who supplied each label, and compare each new model with the last.

A backdoor stays silent until a rare trigger appears. Accept only models signed by a known supplier, and search for triggers.

Model file tampering leaves the weights alone, and changes the settings around them. Check the whole file, and its signature.

A self-improving assistant can be taught bad habits. A person has to approve any lesson that adds a power. Some of the attacks in this lab still get through, on purpose.

The last two work against a model in use. An adversarial example changes a photo too slightly for a person to notice. Cross-check with a second, different model.

Reasoning slowdown leaves puzzles in its reading, so that it thinks longer and costs more. Set the effort from the user's question alone.

## Scene 4: What they add up to

[SCREEN: Three takeaways.]

- Know where a model and its data came from.
- Return only what the caller needs.
- Accuracy tests do not find hidden behaviour.

So check where a model and its data came from, and return only what a caller needs.

Do not rely on an accuracy test. A tampered model can pass one, and still do what the adversary wants.
