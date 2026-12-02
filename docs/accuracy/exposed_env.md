# `exposed_env` accuracy

Lab source revision `f8b94312e6c9`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 4 | 0 | 0 | 0 | 0 | 125 | 123 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `cloud_credentials_exposed` | 1 | 0 | 0 |
| `env_file_exposed` | 1 | 0 | 0 |
| `git_repository_exposed` | 2 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (4)

- `ef-gitindex` / `git_repository_exposed` at `https://ef-gitindex.lab.test/.git/index`: ef-init.sh serves /.git/index with the Git index signature ("DIRC" + supported version); exposed_env confirms it by content, HEAD and config being absent.
- `leaky` / `cloud_credentials_exposed` at `http://leaky.lab.test/.aws/credentials`: /.aws/credentials is served with an access key pair.
- `leaky` / `env_file_exposed` at `http://leaky.lab.test/.env`: /.env is served (DATABASE_URL, STRIPE_SECRET_KEY, APP_KEY).
- `leaky` / `git_repository_exposed` at `http://leaky.lab.test/.git/HEAD`: /.git/HEAD and /.git/config are served.

