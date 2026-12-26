# `security_txt` accuracy

Lab source revision `3a30174869de`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 145 | 0 | 0 | 0 | 0 | 314 | 170 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `security_txt_contact_missing` | 3 | 0 | 0 |
| `security_txt_expired` | 3 | 0 | 0 |
| `security_txt_expires_invalid` | 4 | 0 | 0 |
| `security_txt_legacy_location` | 3 | 0 | 0 |
| `security_txt_missing` | 132 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (145)

- `airflow` / `security_txt_missing` at `http://airflow.lab.test:8080/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `cs-img` / `security_txt_missing` at `https://cs-img.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `cs-markup` / `security_txt_missing` at `https://cs-markup.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `cs-script` / `security_txt_missing` at `https://cs-script.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `cs-sri` / `security_txt_missing` at `https://cs-sri.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `cs-sriok` / `security_txt_missing` at `https://cs-sriok.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `cs-style` / `security_txt_missing` at `https://cs-style.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `cst-missing` / `security_txt_missing` at `https://cst-missing.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `cst-objects` / `security_txt_missing` at `https://cst-objects.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `cst-private` / `security_txt_missing` at `https://cst-private.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `cst-public` / `security_txt_missing` at `https://cst-public.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `cst-raw` / `security_txt_missing` at `https://cst-raw.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `drupal` / `security_txt_missing` at `http://drupal.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `dvwa` / `security_txt_missing` at `http://dvwa.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ef-apishell` / `security_txt_missing` at `https://ef-apishell.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ef-archive` / `security_txt_missing` at `https://ef-archive.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ef-default` / `security_txt_missing` at `https://ef-default.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ef-dsstore` / `security_txt_missing` at `https://ef-dsstore.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ef-dump` / `security_txt_missing` at `https://ef-dump.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ef-dumpgz` / `security_txt_missing` at `https://ef-dumpgz.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ef-gitindex` / `security_txt_missing` at `https://ef-gitindex.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ef-gitlabci` / `security_txt_missing` at `https://ef-gitlabci.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ef-hg` / `security_txt_missing` at `https://ef-hg.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ef-jenkins` / `security_txt_missing` at `https://ef-jenkins.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ef-mapbig` / `security_txt_missing` at `https://ef-mapbig.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ef-mapcss` / `security_txt_missing` at `https://ef-mapcss.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ef-mapguess` / `security_txt_missing` at `https://ef-mapguess.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ef-mapguessnames` / `security_txt_missing` at `https://ef-mapguessnames.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ef-mapinline` / `security_txt_missing` at `https://ef-mapinline.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ef-mapmany` / `security_txt_missing` at `https://ef-mapmany.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ef-mapnames` / `security_txt_missing` at `https://ef-mapnames.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ef-mapneg` / `security_txt_missing` at `https://ef-mapneg.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ef-mapspa` / `security_txt_missing` at `https://ef-mapspa.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ef-more1` / `security_txt_missing` at `https://ef-more1.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ef-more2` / `security_txt_missing` at `https://ef-more2.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ef-more3` / `security_txt_missing` at `https://ef-more3.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ef-morelook` / `security_txt_missing` at `https://ef-morelook.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ef-phpbak` / `security_txt_missing` at `https://ef-phpbak.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ef-phpinfo` / `security_txt_missing` at `https://ef-phpinfo.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ef-phprun` / `security_txt_missing` at `https://ef-phprun.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ef-schema` / `security_txt_missing` at `https://ef-schema.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ef-serverinfo` / `security_txt_missing` at `https://ef-serverinfo.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ef-sourcemap` / `security_txt_missing` at `https://ef-sourcemap.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ef-svn` / `security_txt_missing` at `https://ef-svn.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ef-swaggerjson` / `security_txt_missing` at `https://ef-swaggerjson.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ef-swaggerui` / `security_txt_missing` at `https://ef-swaggerui.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `grafana` / `security_txt_missing` at `http://grafana.lab.test:3000/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `hh-meta-csp` / `security_txt_missing` at `http://hh-meta-csp.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `js-bootstrap` / `security_txt_missing` at `https://js-bootstrap.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `js-bundle` / `security_txt_missing` at `https://js-bundle.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `js-cdn` / `security_txt_missing` at `https://js-cdn.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `js-current` / `security_txt_missing` at `https://js-current.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `js-jquery` / `security_txt_missing` at `https://js-jquery.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `js-mention` / `security_txt_missing` at `https://js-mention.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `js-moment` / `security_txt_missing` at `https://js-moment.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `js-more1` / `security_txt_missing` at `https://js-more1.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `js-more2` / `security_txt_missing` at `https://js-more2.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `js-more3` / `security_txt_missing` at `https://js-more3.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `js-morecdn` / `security_txt_missing` at `https://js-morecdn.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `js-morecurrent` / `security_txt_missing` at `https://js-morecurrent.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `js-moremention` / `security_txt_missing` at `https://js-moremention.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `js-renamed` / `security_txt_missing` at `https://js-renamed.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `juice-shop` / `security_txt_expires_invalid` at `http://juice-shop.lab.test:3000/.well-known/security.txt`: security.txt oracle (sectxt 0.9.8, CI header-truth run 50509147536, 2026-12-19): the app serves its own file at /.well-known/security.txt and sectxt reports invalid_expiry for it (not an RFC 3339 date and time), as the app ships.
- `jupyter-open` / `security_txt_missing` at `http://jupyter-open.lab.test:8888/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `jupyter-pw` / `security_txt_missing` at `http://jupyter-pw.lab.test:8888/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `jupyter-token` / `security_txt_missing` at `http://jupyter-token.lab.test:8888/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ks-baas-anon` / `security_txt_missing` at `https://ks-baas-anon.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ks-baas-bundle` / `security_txt_missing` at `https://ks-baas-bundle.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ks-baas-docs` / `security_txt_missing` at `https://ks-baas-docs.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ks-baas-firebase` / `security_txt_missing` at `https://ks-baas-firebase.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ks-baas-hasura` / `security_txt_missing` at `https://ks-baas-hasura.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ks-baas-hasuradocs` / `security_txt_missing` at `https://ks-baas-hasuradocs.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ks-baas-inline` / `security_txt_missing` at `https://ks-baas-inline.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ks-baas-jwts` / `security_txt_missing` at `https://ks-baas-jwts.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ks-baas-secret` / `security_txt_missing` at `https://ks-baas-secret.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ks-baas-smap` / `security_txt_missing` at `https://ks-baas-smap.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ks-baas-token` / `security_txt_missing` at `https://ks-baas-token.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ks-github` / `security_txt_missing` at `https://ks-github.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ks-inline` / `security_txt_missing` at `https://ks-inline.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ks-kinds` / `security_txt_missing` at `https://ks-kinds.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ks-kinds2` / `security_txt_missing` at `https://ks-kinds2.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ks-kinds2fake` / `security_txt_missing` at `https://ks-kinds2fake.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ks-kindsfake` / `security_txt_missing` at `https://ks-kindsfake.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ks-privkey` / `security_txt_missing` at `https://ks-privkey.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ks-public` / `security_txt_missing` at `https://ks-public.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ks-smap-clean` / `security_txt_missing` at `https://ks-smap-clean.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ks-smap-gh` / `security_txt_missing` at `https://ks-smap-gh.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ks-smap-live` / `security_txt_missing` at `https://ks-smap-live.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ks-smap-test` / `security_txt_missing` at `https://ks-smap-test.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `ks-testkey` / `security_txt_missing` at `https://ks-testkey.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `leaky` / `security_txt_missing` at `http://leaky.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `mongo-express` / `security_txt_missing` at `http://mongo-express.lab.test:8081/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `oa-adminer` / `security_txt_missing` at `http://oa-adminer.lab.test:8080/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `oa-consul` / `security_txt_missing` at `http://oa-consul.lab.test:8500/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `oa-flink` / `security_txt_missing` at `http://oa-flink.lab.test:8081/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `oa-httpd` / `security_txt_missing` at `http://oa-httpd.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `oa-jaeger` / `security_txt_missing` at `http://oa-jaeger.lab.test:16686/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `oa-jenkins` / `security_txt_missing` at `http://oa-jenkins.lab.test:8080/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `oa-kafkaui` / `security_txt_missing` at `http://oa-kafkaui.lab.test:8080/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `oa-mailpit` / `security_txt_missing` at `http://oa-mailpit.lab.test:8025/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `oa-nginxstatus` / `security_txt_missing` at `http://oa-nginxstatus.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `oa-nodered` / `security_txt_missing` at `http://oa-nodered.lab.test:1880/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `oa-nomad` / `security_txt_missing` at `http://oa-nomad.lab.test:4646/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `oa-pgadmin` / `security_txt_missing` at `http://oa-pgadmin.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `oa-prometheus` / `security_txt_missing` at `http://oa-prometheus.lab.test:9090/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `oa-pushgateway` / `security_txt_missing` at `http://oa-pushgateway.lab.test:9091/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `oa-rediscommander` / `security_txt_missing` at `http://oa-rediscommander.lab.test:8081/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `oa-solr` / `security_txt_missing` at `http://oa-solr.lab.test:8983/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `oa-tomcat` / `security_txt_missing` at `http://oa-tomcat.lab.test:8080/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `oa-traefik` / `security_txt_missing` at `http://oa-traefik.lab.test:8080/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `phpmyadmin` / `security_txt_missing` at `http://phpmyadmin.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `portainer` / `security_txt_missing` at `http://portainer.lab.test:9000/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `rabbitmq` / `security_txt_missing` at `http://rabbitmq.lab.test:15672/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `spark` / `security_txt_missing` at `http://spark.lab.test:8080/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `sx-baddate` / `security_txt_expires_invalid` at `https://sx-baddate.lab.test/.well-known/security.txt`: "Thu, 31 Dec 2099 18:37:07 -0800" is not an RFC 3339 date and time.
- `sx-catchall` / `security_txt_missing` at `https://sx-catchall.lab.test/.well-known/security.txt`: every unknown path answers the same "Nothing here." text, so this is the not-found page, not a file.
- `sx-emptycontact` / `security_txt_contact_missing` at `https://sx-emptycontact.lab.test/.well-known/security.txt`: "Contact:" has no value.
- `sx-expired` / `security_txt_expired` at `https://sx-expired.lab.test/.well-known/security.txt`: Expires: 2020-01-31T12:00:00Z has passed.
- `sx-legacy` / `security_txt_legacy_location` at `https://sx-legacy.lab.test/security.txt`: /.well-known/security.txt is a 404; /security.txt serves the file.
- `sx-legacyold` / `security_txt_expired` at `https://sx-legacyold.lab.test/security.txt`: Expires: 2020-01-31T12:00:00Z has passed.
- `sx-legacyold` / `security_txt_legacy_location` at `https://sx-legacyold.lab.test/security.txt`: /.well-known/security.txt is a 404; /security.txt serves the file.
- `sx-legacyspa` / `security_txt_legacy_location` at `https://sx-legacyspa.lab.test/security.txt`: /.well-known/security.txt answers the HTML shell; /security.txt serves the file.
- `sx-nocontact` / `security_txt_contact_missing` at `https://sx-nocontact.lab.test/.well-known/security.txt`: the file has Policy and Expires only.
- `sx-noexpires` / `security_txt_expires_invalid` at `https://sx-noexpires.lab.test/.well-known/security.txt`: the file has Contact only.
- `sx-signed` / `security_txt_expired` at `https://sx-signed.lab.test/.well-known/security.txt`: the signed text says Expires: 2020-01-31T12:00:00Z, which has passed.
- `sx-twodates` / `security_txt_expires_invalid` at `https://sx-twodates.lab.test/.well-known/security.txt`: the file has two Expires lines; RFC 9116 allows one.
- `sx-typo` / `security_txt_contact_missing` at `https://sx-typo.lab.test/.well-known/security.txt`: "Contacts" is not a field of RFC 9116, so there is no Contact.
- `tls-3des` / `security_txt_missing` at `https://tls-3des.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `tls-rc4` / `security_txt_missing` at `https://tls-rc4.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `tp-cname` / `security_txt_missing` at `https://tp-cname.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `tp-css` / `security_txt_missing` at `https://tp-css.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `tp-delete` / `security_txt_missing` at `https://tp-delete.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `tp-frame` / `security_txt_missing` at `https://tp-frame.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `tp-gone` / `security_txt_missing` at `https://tp-gone.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `tp-inert` / `security_txt_missing` at `https://tp-inert.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `tp-live` / `security_txt_missing` at `https://tp-live.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `tp-nodns` / `security_txt_missing` at `https://tp-nodns.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `tp-oldname` / `security_txt_missing` at `https://tp-oldname.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `tp-own` / `security_txt_missing` at `https://tp-own.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `tp-preload` / `security_txt_missing` at `https://tp-preload.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `tp-redeem` / `security_txt_missing` at `https://tp-redeem.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `tp-sri` / `security_txt_missing` at `https://tp-sri.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `tp-two` / `security_txt_missing` at `https://tp-two.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `webgoat` / `security_txt_missing` at `http://webgoat.lab.test:8080/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.
- `wordpress` / `security_txt_missing` at `http://wordpress.lab.test/.well-known/security.txt`: Neither /.well-known/security.txt nor /security.txt is on this site.

