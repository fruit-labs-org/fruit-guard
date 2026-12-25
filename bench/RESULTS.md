# What we measured

Measured 2026-12-25 with version 0.1.0 on an Apple M1 Max. Numbers about security tools are easy to bend, so each one says how it was made.

## Shield: attacks from an outside test set

[GoTestWAF](https://github.com/wallarm/gotestwaf) is an open set of attacks for testing web firewalls. We sent its plain and URL-encoded payloads straight into the shield, with rate limits and lockouts off, so every payload was judged alone.

| | Stopped |
| --- | --- |
| First version, before we looked at the set | 300 of 435 (69%) |
| **Held-out half: 197 payloads we had not looked at while improving the other half** | **177 (89.8%)** |
| Everything, after we fixed the gaps we found | 434 of 435 |

Take 89.8% as the honest number for attacks nobody has shown us yet. 434 of 435 only says that known gaps are closed.

Harmless requests from the same set: 141 of 141 passed.

Not counted: payloads that are base64-encoded as a whole, because most apps never decode them. Form uploads were tested as decoded fields.

## Shield: cost

About 0.05 ms of processor time for a JSON request with 30 fields.

## Scanner: apps that are unsafe on purpose

| App | Files | Critical | High |
| --- | --- | --- | --- |
| [NodeGoat](https://github.com/OWASP/NodeGoat) (Express, MongoDB) | 83 | 4 | 4 |
| [Juice Shop](https://github.com/juice-shop/juice-shop) (Express, Angular) | 1052 | 14 | 44 |
| [PyGoat](https://github.com/adeyosemanputra/pygoat) (Django) | 408 | 6 | 38 |

These are findings, not a score: we did not check every one by hand, and these apps also contain holes that no scanner of this kind can see, such as missing permission checks. Among the findings are the `eval` calls in NodeGoat and the SQL injection in the login and search of Juice Shop.

On eight of our own projects (1546 files) it reported nothing of medium severity or higher. We used those projects to remove false alarms, so expect some on yours.

## Limits

- The scanner follows data inside one file, not across files.
- Deep analysis covers JavaScript, TypeScript and Python. Other languages get pattern checks.
- The shield knows patterns. A new trick, or a mistake in your own logic, can get past it.
- The text check finds known tricks. A clean result is not proof that a text is harmless.
