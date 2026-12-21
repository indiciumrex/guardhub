# `third_party_scripts` accuracy

Lab source revision `f3a880c89603`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 6 | 0 | 0 | 0 | 0 | 263 | 258 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `script_domain_lapsing` | 2 | 0 | 0 |
| `script_domain_unregistered` | 4 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (6)

- `tp-cname` / `script_domain_unregistered` at `tp-lost.test`: tp-lost.test does not exist in DNS (NXDOMAIN) and the registry answers 404.
- `tp-delete` / `script_domain_lapsing` at `tp-delete.test`: tp-delete.test does not exist in DNS (NXDOMAIN) and the registry lists it for deletion.
- `tp-gone` / `script_domain_unregistered` at `tp-gone.test`: tp-gone.test does not exist in DNS (NXDOMAIN) and the registry answers 404.
- `tp-redeem` / `script_domain_lapsing` at `tp-redeem.test`: tp-redeem.test does not exist in DNS (NXDOMAIN) and the registry lists it for deletion.
- `tp-two` / `script_domain_unregistered` at `tp-gone.test`: tp-gone.test does not exist in DNS (NXDOMAIN) and the registry answers 404.
- `tp-two` / `script_domain_unregistered` at `tp-lost.test`: tp-lost.test does not exist in DNS (NXDOMAIN) and the registry answers 404.

