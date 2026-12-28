# `tls_cert` accuracy

Lab source revision `d09b2df44c01`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 98 | 0 | 0 | 0 | 0 | 343 | 245 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `cert_expired` | 1 | 0 | 0 |
| `cert_hostname_mismatch` | 1 | 0 | 0 |
| `cert_untrusted` | 3 | 0 | 0 |
| `http_not_redirected` | 1 | 0 | 0 |
| `https_unavailable` | 91 | 0 | 0 |
| `legacy_tls_supported` | 1 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (98)

- `airflow` / `https_unavailable` at `airflow.lab.test:443`: Nothing listens on 443: the standalone web server serves plain HTTP on :8080.
- `dd-broken` / `https_unavailable` at `broken.dd.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `dd-dkim1024` / `https_unavailable` at `dkim1024.dd.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `dd-dkim512` / `https_unavailable` at `dkim512.dd.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `dd-good` / `https_unavailable` at `good.dd.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `dd-nocaa` / `https_unavailable` at `nocaa.dd.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `dd-nomail` / `https_unavailable` at `nomail.dd.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `dd-nosts` / `https_unavailable` at `nosts.dd.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `dd-notlsrpt` / `https_unavailable` at `notlsrpt.dd.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `dd-rsasha1` / `https_unavailable` at `rsasha1.dd.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `dd-sha1ds` / `https_unavailable` at `sha1ds.dd.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `dd-stsbroken` / `https_unavailable` at `stsbroken.dd.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `dd-stsmismatch` / `https_unavailable` at `stsmismatch.dd.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `dd-ststesting` / `https_unavailable` at `ststesting.dd.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `dd-unsigned` / `https_unavailable` at `unsigned.dd.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `dd-www` / `https_unavailable` at `www.good.dd.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `dns-axfr` / `https_unavailable` at `axfr.dns.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `dns-chunked` / `https_unavailable` at `chunked.dns.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `dns-dkimonly` / `https_unavailable` at `dkimonly.dns.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `dns-dkimreject` / `https_unavailable` at `dkimreject.dns.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `dns-good` / `https_unavailable` at `good.dns.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `dns-nodmarc` / `https_unavailable` at `nodmarc.dns.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `dns-nomail` / `https_unavailable` at `nomail.dns.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `dns-nospf` / `https_unavailable` at `nospf.dns.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `dns-nullmx` / `https_unavailable` at `nullmx.dns.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `dns-openres` / `https_unavailable` at `openres.dns.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `dns-plusall` / `https_unavailable` at `plusall.dns.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `dns-pnone` / `https_unavailable` at `pnone.dns.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `dns-toomany` / `https_unavailable` at `toomany.dns.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `dns-twospf` / `https_unavailable` at `twospf.dns.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `drupal` / `https_unavailable` at `drupal.lab.test:443`: Nothing listens on 443.
- `dvwa` / `https_unavailable` at `dvwa.lab.test:443`: Nothing listens on 443.
- `grafana` / `https_unavailable` at `grafana.lab.test:443`: Nothing listens on 443.
- `hh-cors-cred` / `https_unavailable` at `hh-cors-cred.lab.test:443`: Plain HTTP only: nothing listens on 443.
- `hh-cors-null` / `https_unavailable` at `hh-cors-null.lab.test:443`: Plain HTTP only: nothing listens on 443.
- `hh-cors-public` / `https_unavailable` at `hh-cors-public.lab.test:443`: Plain HTTP only: nothing listens on 443.
- `hh-csp-strict` / `https_unavailable` at `hh-csp-strict.lab.test:443`: Plain HTTP only: nothing listens on 443.
- `hh-csp-weak` / `https_unavailable` at `hh-csp-weak.lab.test:443`: Plain HTTP only: nothing listens on 443.
- `hh-csrf-cookie` / `https_unavailable` at `hh-csrf-cookie.lab.test:443`: Plain HTTP only: nothing listens on 443.
- `hh-meta-csp` / `https_unavailable` at `hh-meta-csp.lab.test:443`: Plain HTTP only: nothing listens on 443.
- `hh-referrer` / `https_unavailable` at `hh-referrer.lab.test:443`: Plain HTTP only: nothing listens on 443.
- `hh-xfo-allowfrom` / `https_unavailable` at `hh-xfo-allowfrom.lab.test:443`: Plain HTTP only: nothing listens on 443.
- `il-aspnetcore` / `https_unavailable` at `il-aspnetcore.lab.test:443`: Plain HTTP only: nothing listens on 443.
- `il-gopanic` / `https_unavailable` at `il-gopanic.lab.test:443`: Plain HTTP only: nothing listens on 443.
- `il-internalip` / `https_unavailable` at `il-internalip.lab.test:443`: Plain HTTP only: nothing listens on 443.
- `il-poweredby` / `https_unavailable` at `il-poweredby.lab.test:443`: Plain HTTP only: nothing listens on 443.
- `il-publicip` / `https_unavailable` at `il-publicip.lab.test:443`: Plain HTTP only: nothing listens on 443.
- `il-symfony` / `https_unavailable` at `il-symfony.lab.test:443`: Plain HTTP only: nothing listens on 443.
- `il-symfonyprod` / `https_unavailable` at `il-symfonyprod.lab.test:443`: Plain HTTP only: nothing listens on 443.
- `juice-shop` / `https_unavailable` at `juice-shop.lab.test:443`: Nothing listens on 443: the app is served over plain HTTP only.
- `jupyter-open` / `https_unavailable` at `jupyter-open.lab.test:443`: Nothing listens on 443: the container serves plain HTTP on :8888 only (docker-compose.lab.yml).
- `jupyter-pw` / `https_unavailable` at `jupyter-pw.lab.test:443`: Nothing listens on 443: the container serves plain HTTP on :8888 only (docker-compose.lab.yml).
- `jupyter-token` / `https_unavailable` at `jupyter-token.lab.test:443`: Nothing listens on 443: the container serves plain HTTP on :8888 only (docker-compose.lab.yml).
- `leaky` / `https_unavailable` at `leaky.lab.test:443`: Nothing listens on 443.
- `mongo-express` / `https_unavailable` at `mongo-express.lab.test:443`: Nothing listens on 443: mongo-express serves plain HTTP on :8081 only.
- `oa-adminer` / `https_unavailable` at `oa-adminer.lab.test:443`: Nothing listens on 443: the product serves plain HTTP on :8080 only.
- `oa-consul` / `https_unavailable` at `oa-consul.lab.test:443`: Nothing listens on 443: the product serves plain HTTP on :8500 only.
- `oa-flink` / `https_unavailable` at `oa-flink.lab.test:443`: Nothing listens on 443: the product serves plain HTTP on :8081 only.
- `oa-httpd` / `https_unavailable` at `oa-httpd.lab.test:443`: Nothing listens on 443: the product serves plain HTTP on :80 only.
- `oa-jaeger` / `https_unavailable` at `oa-jaeger.lab.test:443`: Nothing listens on 443: the product serves plain HTTP on :16686 only.
- `oa-jenkins` / `https_unavailable` at `oa-jenkins.lab.test:443`: Nothing listens on 443: the product serves plain HTTP on :8080 only.
- `oa-kafkaui` / `https_unavailable` at `oa-kafkaui.lab.test:443`: Nothing listens on 443: the product serves plain HTTP on :8080 only.
- `oa-mailpit` / `https_unavailable` at `oa-mailpit.lab.test:443`: Nothing listens on 443: the product serves plain HTTP on :8025 only.
- `oa-nginxstatus` / `https_unavailable` at `oa-nginxstatus.lab.test:443`: Nothing listens on 443: the product serves plain HTTP on :80 only.
- `oa-nodered` / `https_unavailable` at `oa-nodered.lab.test:443`: Nothing listens on 443: the product serves plain HTTP on :1880 only.
- `oa-nomad` / `https_unavailable` at `oa-nomad.lab.test:443`: Nothing listens on 443: the product serves plain HTTP on :4646 only.
- `oa-pgadmin` / `https_unavailable` at `oa-pgadmin.lab.test:443`: Nothing listens on 443: the product serves plain HTTP on :80 only.
- `oa-prometheus` / `https_unavailable` at `oa-prometheus.lab.test:443`: Nothing listens on 443: the product serves plain HTTP on :9090 only.
- `oa-pushgateway` / `https_unavailable` at `oa-pushgateway.lab.test:443`: Nothing listens on 443: the product serves plain HTTP on :9091 only.
- `oa-rediscommander` / `https_unavailable` at `oa-rediscommander.lab.test:443`: Nothing listens on 443: the product serves plain HTTP on :8081 only.
- `oa-solr` / `https_unavailable` at `oa-solr.lab.test:443`: Nothing listens on 443: the product serves plain HTTP on :8983 only.
- `oa-tomcat` / `https_unavailable` at `oa-tomcat.lab.test:443`: Nothing listens on 443: the product serves plain HTTP on :8080 only.
- `oa-traefik` / `https_unavailable` at `oa-traefik.lab.test:443`: Nothing listens on 443: the product serves plain HTTP on :8080 only.
- `phpmyadmin` / `https_unavailable` at `phpmyadmin.lab.test:443`: Nothing listens on 443.
- `portainer` / `https_unavailable` at `portainer.lab.test:443`: Nothing listens on 443: Portainer serves HTTP :9000 and its own HTTPS on :9443 (and the tunnel on :8000), never 443.
- `rabbitmq` / `https_unavailable` at `rabbitmq.lab.test:443`: Nothing listens on 443: the image's listeners are AMQP :5672 and the management UI on plain HTTP :15672 (no TLS listener configured).
- `spark` / `https_unavailable` at `spark.lab.test:443`: Nothing listens on 443: the master serves its UI on plain HTTP :8080 (and RPC on :7077).
- `st-azure` / `https_unavailable` at `azpos.st.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `st-bitbucket` / `https_unavailable` at `bbpos.st.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `st-chain` / `https_unavailable` at `chainpos.st.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `st-claimed` / `https_unavailable` at `claimed.st.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `st-dangling` / `https_unavailable` at `dangpos.st.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `st-edgecase` / `https_unavailable` at `edgecase.st.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `st-newprov` / `https_unavailable` at `newprov.st.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `st-plain` / `https_unavailable` at `plain.st.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `st-s3` / `https_unavailable` at `s3pos.st.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `st-scope` / `https_unavailable` at `scope.st.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `st-surge` / `https_unavailable` at `surgepos.st.lab.test:443`: Plain HTTP only (dns-web): nothing listens on 443.
- `td-sha1` / `cert_untrusted` at `td-sha1.lab.test:443`: Browsers (and Go's verifier, which tls_cert uses) reject SHA-1 signed certificates since 2017; OpenSSL/testssl still build the chain ('passed').
- `tls-expired` / `cert_expired` at `tls-expired.lab.test:443`: labpki 'expired': notAfter is 30 days in the past (chain otherwise valid).
- `tls-httponly` / `https_unavailable` at `tls-httponly.lab.test:443`: Nothing listens on 443.
- `tls-legacy` / `legacy_tls_supported` at `tls-legacy.lab.test:443`: nginx ssl_protocols includes TLSv1 (SECLEVEL=0).
- `tls-nochain` / `cert_untrusted` at `tls-nochain.lab.test:443`: labpki 'nochain': the intermediate is not served, so the chain cannot be built to the root.
- `tls-noredirect` / `http_not_redirected` at `http://tls-noredirect.lab.test/`: Port 80 serves the page (200) instead of redirecting to HTTPS.
- `tls-selfsigned` / `cert_untrusted` at `tls-selfsigned.lab.test:443`: labpki 'selfsigned': the leaf is self-signed, not under the lab root.
- `tls-wronghost` / `cert_hostname_mismatch` at `tls-wronghost.lab.test:443`: labpki 'wronghost': the certificate names only other.lab.test.
- `webgoat` / `https_unavailable` at `webgoat.lab.test:443`: Nothing listens on 443.
- `wordpress` / `https_unavailable` at `wordpress.lab.test:443`: Nothing listens on 443.

