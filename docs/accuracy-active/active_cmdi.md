# `active_cmdi` accuracy

Lab source revision `fee50bd6591c`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 3 | 0 | 0 | 0 | 0 | 38 | 37 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `command_injection` | 3 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (3)

- `av-cmdi` / `command_injection` at `http://av-cmdi.lab.test/lookup?host`: host is appended to `echo Looking up ...` and run by /bin/sh -c.
- `av-cmdi` / `command_injection` at `http://av-cmdi.lab.test/report?name`: name is placed inside double quotes in a /bin/sh -c command line; $(...) expands there.
- `av-cmdi` / `command_injection` at `http://av-cmdi.lab.test/trace?target`: target sits in the middle of `echo Tracing ... complete`, run by /bin/sh -c.

