# `weak_signing_keys` accuracy

Lab source revision `f3a880c89603`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 12 | 0 | 0 | 0 | 0 | 263 | 251 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `jwt_key_known` | 3 | 0 | 0 |
| `session_id_key_known` | 4 | 0 | 0 |
| `session_key_known` | 5 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (12)

- `mongo-express` / `session_id_key_known` at `http://mongo-express.lab.test:8081/#set-cookie=mongo-express`: Signing oracle (badsecrets 1.3.0, CI header-truth run 50530887949, 2026-12-19): the express-session cookie is signed with 'sessionsecret', the image's documented default for ME_CONFIG_SITE_SESSIONSECRET.
- `wk-cookiesess` / `session_key_known` at `https://wk-cookiesess.lab.test/#set-cookie=notes`: cookie-session keys is ["secret"]; the session lives in the cookie.
- `wk-django` / `session_key_known` at `https://wk-django.lab.test/#set-cookie=sessionid`: Django SECRET_KEY is "changeme"; the session lives in the cookie.
- `wk-explogin` / `session_id_key_known` at `https://wk-explogin.lab.test/account/login#set-cookie=connect.sid`: express-session secret is "your-secret-key".
- `wk-express` / `session_id_key_known` at `https://wk-express.lab.test/#set-cookie=connect.sid`: express-session secret is "keyboard cat", the key of its README.
- `wk-flask` / `session_key_known` at `https://wk-flask.lab.test/#set-cookie=session`: Flask SECRET_KEY is "dev", the key of the Flask tutorial.
- `wk-flasklogin` / `session_key_known` at `https://wk-flasklogin.lab.test/account/login#set-cookie=session`: Flask SECRET_KEY is the example of Flask's configuration guide.
- `wk-jwt256` / `jwt_key_known` at `https://wk-jwt256.lab.test/#set-cookie=access_token`: HS256 with the key "secret".
- `wk-jwt384` / `jwt_key_known` at `https://wk-jwt384.lab.test/#set-cookie=access_token`: HS384 with the example key of jwt.io.
- `wk-jwt512` / `jwt_key_known` at `https://wk-jwt512.lab.test/#set-cookie=access_token`: HS512 with the default key of Supabase's local setup.
- `wk-parser` / `session_id_key_known` at `https://wk-parser.lab.test/#set-cookie=theme`: cookie-parser secret is "secret".
- `wk-rack` / `session_key_known` at `https://wk-rack.lab.test/#set-cookie=rack.session`: Rack 2.2 Rack::Session::Cookie secret is "change_me", the example of its documentation (badsecrets rack2 verifier, its own key lists).

