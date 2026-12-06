# `active_auth` accuracy

Lab source revision `fee50bd6591c`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 3 | 0 | 0 | 0 | 0 | 38 | 37 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `reset_enumeration` | 1 | 0 | 0 |
| `session_fixation` | 1 | 0 | 0 |
| `username_enumeration` | 1 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (3)

- `av-auth` / `reset_enumeration` at `http://av-auth.lab.test/forgot`: the reset form confirms a real address and denies an unknown one, revealing which accounts exist.
- `av-auth` / `session_fixation` at `http://av-auth.lab.test/login`: a session id issued before login stays valid and authenticated after login; the server never rotates it.
- `av-auth` / `username_enumeration` at `http://av-auth.lab.test/login`: the login form says 'wrong password' for a real account and 'no account' for an unknown one.

