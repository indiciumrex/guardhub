# `domain_registration` accuracy

Lab source revision `ecddf4e80edb`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 6 | 0 | 0 | 0 | 0 | 265 | 260 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `domain_expired` | 1 | 0 | 0 |
| `domain_expiring_soon` | 3 | 0 | 0 |
| `domain_transfer_lock_missing` | 2 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (6)

- `dr-both` / `domain_expiring_soon` at `dr-both.lab.test`: the expiration date is three days away.
- `dr-both` / `domain_transfer_lock_missing` at `dr-both.lab.test`: its status list has neither client nor server transfer prohibited.
- `dr-expired` / `domain_expired` at `dr-expired.lab.test`: the expiration date is nine days in the past.
- `dr-soon` / `domain_expiring_soon` at `dr-soon.lab.test`: the expiration date is six days away.
- `dr-sub` / `domain_expiring_soon` at `dr-sub.lab.test`: the expiration date of dr-sub.lab.test, the registered domain, is ten days away.
- `dr-unlocked` / `domain_transfer_lock_missing` at `dr-unlocked.lab.test`: its status list has neither client nor server transfer prohibited.

