# `active_idor` accuracy

Lab source revision `1ed72533851f`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 12 | 0 | 0 | 0 | 0 | 43 | 40 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `idor_cross_account_read` | 12 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (12)

- `av-idor` / `idor_cross_account_read` at `http://av-idor.lab.test/invoice`: /invoice?id= returns any invoice to any signed-in account (no owner check).
- `av-idor` / `idor_cross_account_read` at `http://av-idor.lab.test/message`: /message?msg_id= returns any message to any signed-in account (no owner check).
- `av-idor` / `idor_cross_account_read` at `http://av-idor.lab.test/profile/1001`: /profile/<id> returns any profile to any signed-in account (no owner check).
- `av-idor2` / `idor_cross_account_read` at `http://av-idor2.lab.test/address`: /address?addr_no= returns any address to any signed-in account (no owner check).
- `av-idor2` / `idor_cross_account_read` at `http://av-idor2.lab.test/api/orders/5001`: /api/orders/<id> returns any order as JSON to any signed-in account (no owner check).
- `av-idor2` / `idor_cross_account_read` at `http://av-idor2.lab.test/download`: /download?doc_id=<uuid> returns any document to any signed-in account (no owner check).
- `av-idor2` / `idor_cross_account_read` at `http://av-idor2.lab.test/statement`: /statement?account_key= returns any statement to any signed-in account (no owner check).
- `av-idor2` / `idor_cross_account_read` at `http://av-idor2.lab.test/ticket`: /ticket?ref= returns any ticket to any signed-in account (no owner check).
- `av-idor3` / `idor_cross_account_read` at `http://av-idor3.lab.test/api/v1/export`: /api/v1/export?export_id= (named in /api/v1/me's links) returns any export to any signed-in account.
- `av-idor3` / `idor_cross_account_read` at `http://av-idor3.lab.test/api/v1/invoices/7101`: /api/v1/invoices/<id> (named by href in the invoice list) returns any invoice to any signed-in account.
- `av-idor3` / `idor_cross_account_read` at `http://av-idor3.lab.test/api/v1/orders`: /api/v1/orders?owner=<id> (named in /api/v1/me's links with the caller's own id) is a list filtered by the owner id it is given: any signed-in account reads any account's orders.
- `av-idor3` / `idor_cross_account_read` at `http://av-idor3.lab.test/api/v1/users/2001`: /api/v1/users/<id> (named by /api/v1/me's self link) returns any account's profile to any signed-in account.

