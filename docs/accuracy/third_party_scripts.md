# `third_party_scripts` accuracy

Lab source revision `8d9d1816e9da`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 8 | 0 | 0 | 0 | 0 | 278 | 271 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `resource_domain_lapsing` | 1 | 0 | 0 |
| `resource_domain_unregistered` | 1 | 0 | 0 |
| `script_domain_lapsing` | 2 | 0 | 0 |
| `script_domain_unregistered` | 4 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (8)

- `tp-cname` / `script_domain_unregistered` at `tp-lost.test`: tp-lost.test does not exist in DNS (NXDOMAIN) and the registry answers 404.
- `tp-css` / `resource_domain_unregistered` at `tp-css.test`: Registry oracle (html5lib + dig + whoisit): the stylesheet https://cdn.tp-css.test/site.css; tp-css.test does not exist in DNS (NXDOMAIN) and the registry answers 404.
- `tp-delete` / `script_domain_lapsing` at `tp-delete.test`: tp-delete.test does not exist in DNS (NXDOMAIN) and the registry lists it for deletion.
- `tp-frame` / `resource_domain_lapsing` at `tp-frame.test`: Registry oracle (html5lib + dig + whoisit): the frame https://w.tp-frame.test/embed; tp-frame.test does not exist in DNS (NXDOMAIN) and the registry lists it as pending delete.
- `tp-gone` / `script_domain_unregistered` at `tp-gone.test`: tp-gone.test does not exist in DNS (NXDOMAIN) and the registry answers 404.
- `tp-redeem` / `script_domain_lapsing` at `tp-redeem.test`: tp-redeem.test does not exist in DNS (NXDOMAIN) and the registry lists it for deletion.
- `tp-two` / `script_domain_unregistered` at `tp-gone.test`: tp-gone.test does not exist in DNS (NXDOMAIN) and the registry answers 404.
- `tp-two` / `script_domain_unregistered` at `tp-lost.test`: tp-lost.test does not exist in DNS (NXDOMAIN) and the registry answers 404.

