# `active_ssti` accuracy

Lab source revision `c8986c52e1fd`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 3 | 0 | 0 | 0 | 0 | 32 | 31 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `template_injection` | 3 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (3)

- `av-ssti` / `template_injection` at `http://av-ssti.lab.test/greet?name`: name is concatenated into the template text, so {{ 7*191 }} is evaluated.
- `av-ssti` / `template_injection` at `http://av-ssti.lab.test/invoice?note`: note is concatenated into the template text, so ${ 7*191 } is evaluated.
- `av-ssti` / `template_injection` at `http://av-ssti.lab.test/subject?title`: title is concatenated into the middle of the template text, so {{ 7*191 }} is evaluated.

