# Public pricing and site policies

The public site links four pages from the footer of every page (the payment provider's site
review looks for them):

| Page | Content | Source |
|---|---|---|
| `/pricing` | plan cards + comparison table | `GET /api/v1/public/plans` (same as the landing page's pricing section) |
| `/terms` | Terms of Service | published text, `GET /api/v1/legal/terms` |
| `/privacy` | Privacy Policy | published text, `GET /api/v1/legal/privacy` |
| `/refunds` | Refund Policy | published text, `GET /api/v1/legal/refunds` |

## Publishing a policy

The texts are **never in this repository** (`.gitignore`, `tests/test_no_legal_texts.py`). They
are published like the KVKK notice (`docs/customer/billing.md`):

1. The founder approves the text and places `<kind>-<version>.txt` (English) and, optionally,
   `<kind>-<version>.tr.txt` (Turkish) in the server's `shared/legal` (`LEGAL_DIR`, mounted
   read-only); `<kind>` is `terms`, `privacy` or `refunds`.
2. The server's `.env` pins them: `LEGAL_<KIND>_VERSION`, `LEGAL_<KIND>_SHA256` (English file)
   and `LEGAL_<KIND>_SHA256_TR` (Turkish file). They take effect on the next deploy.
3. A missing, changed or unreadable English file means "not published": the API answers
   `404 policy_not_published` and the page says the text is not published yet. The Turkish text
   is shown only when its own pin is set and matches; otherwise the English text is shown.

The page shows the version and the English text's SHA-256, so a reader can check what applied.

> **Before go-live**, a lawyer reviews the Terms of Service, the Privacy Policy, the Refund
> Policy and the KVKK notice together (payment provider, Merchant of Record wording, consumer
> withdrawal rules, data transfers abroad).
