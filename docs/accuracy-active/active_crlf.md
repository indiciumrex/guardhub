# `active_crlf` accuracy

Lab source revision `982e12f5d339`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 4 | 0 | 0 | 0 | 0 | 40 | 39 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `header_injection` | 4 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (4)

- `av-crlf` / `header_injection` at `http://av-crlf.lab.test/download?name`: name goes into the Content-Disposition file name as it came.
- `av-crlf` / `header_injection` at `http://av-crlf.lab.test/go?from`: from is appended to the redirect's Location as it came: a line break starts a header of its own.
- `av-crlf` / `header_injection` at `http://av-crlf.lab.test/lang?l`: l goes into the Set-Cookie value as it came.
- `av-crlf` / `header_injection` at `http://av-crlf.lab.test/next?step`: the filter removes the CR LF pair only: a bare LF still breaks the Location line.

