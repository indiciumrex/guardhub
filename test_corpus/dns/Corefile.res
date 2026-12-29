# dns-res: the scanner's recursive resolver in the lab (SCANNER_DNS_SERVER). It answers the
# lab zones itself and passes every other name to Docker's resolver. It is NOT the
# nameserver of any zone, so it never appears in an open-resolver test.
# For subdomain_takeover and cloud_storage it also serves st.lab.test and stand-ins of provider zones
# (provider-live.db: every name exists; provider-gone.db: no name exists). They are visible
# only on the lab network, which has no internet.
_dmarc.lab.test:53 {
    file /zones/lab-dmarc.db
}
dns.lab.test:53 {
    file /zones/dns.lab.test.db
}
axfr.dns.lab.test:53 {
    file /zones/axfr.db
}
openres.dns.lab.test:53 {
    file /zones/openres.db
}
st.lab.test:53 {
    file /zones/st.lab.test.db
}
s3.amazonaws.com:53 s3-website-eu-west-1.amazonaws.com:53 blob.core.windows.net:53 storage.googleapis.com:53 bitbucket.io:53 surge.sh:53 github.io:53 elasticbeanstalk.com:53 pages-host.test:53 canny.io:53 pantheonsite.io:53 pingdom.com:53 readthedocs.io:53 {
    file /zones/provider-live.db
}
azurewebsites.net:53 gone-cdn.test:53 {
    file /zones/provider-gone.db
}
# ---- dns_depth (dns/dd/): the parent zone (with labdns's DS records) and one zone per target.
# Signed zones are signed on the fly by CoreDNS's dnssec plugin with labdns's throwaway keys.
dd.lab.test:53 {
    file /ddkeys/dd.lab.test.db
}
good.dd.lab.test:53 {
    file /zones/dd/good.db
    dnssec {
        key file /ddkeys/Kgood.dd.lab.test
    }
}
broken.dd.lab.test:53 {
    file /zones/dd/broken.db
    dnssec {
        key file /ddkeys/Kbroken.dd.lab.test
    }
}
unsigned.dd.lab.test:53 {
    file /zones/dd/unsigned.db
}
nocaa.dd.lab.test:53 {
    file /zones/dd/nocaa.db
    dnssec {
        key file /ddkeys/Knocaa.dd.lab.test
    }
}
nosts.dd.lab.test:53 {
    file /zones/dd/nosts.db
    dnssec {
        key file /ddkeys/Knosts.dd.lab.test
    }
}
nomail.dd.lab.test:53 {
    file /zones/dd/nomail.db
    dnssec {
        key file /ddkeys/Knomail.dd.lab.test
    }
}
rsasha1.dd.lab.test:53 {
    file /zones/dd/rsasha1.db
    dnssec {
        key file /ddkeys/Krsasha1.dd.lab.test
    }
}
sha1ds.dd.lab.test:53 {
    file /zones/dd/sha1ds.db
    dnssec {
        key file /ddkeys/Ksha1ds.dd.lab.test
    }
}
ststesting.dd.lab.test:53 {
    file /zones/dd/ststesting.db
    dnssec {
        key file /ddkeys/Kststesting.dd.lab.test
    }
}
stsbroken.dd.lab.test:53 {
    file /zones/dd/stsbroken.db
    dnssec {
        key file /ddkeys/Kstsbroken.dd.lab.test
    }
}
stsmismatch.dd.lab.test:53 {
    file /zones/dd/stsmismatch.db
    dnssec {
        key file /ddkeys/Kstsmismatch.dd.lab.test
    }
}
notlsrpt.dd.lab.test:53 {
    file /zones/dd/notlsrpt.db
    dnssec {
        key file /ddkeys/Knotlsrpt.dd.lab.test
    }
}
dkim1024.dd.lab.test:53 {
    file /zones/dd/dkim1024.db
    dnssec {
        key file /ddkeys/Kdkim1024.dd.lab.test
    }
}
dkim512.dd.lab.test:53 {
    file /zones/dd/dkim512.db
    dnssec {
        key file /ddkeys/Kdkim512.dd.lab.test
    }
}
# lab.test itself answers a definite "no CAA" (so the CAA climb of the dd targets ends there);
# every other name still goes to Docker's resolver. Not a "lab.test:53" block: CoreDNS routes a
# DS query to the HIGHEST enclosing zone it serves, which would then hide dd.lab.test's DS records.
.:53 {
    # cloud_storage (cloudstorage/): names under the cst-* sites that CNAME to the storage stand-ins
    template IN A media.cst-public.lab.test {
        match "^media[.]cst-public[.]lab[.]test[.]$"
        answer "{{ .Name }} 60 IN CNAME gh-lab-public-list.s3.amazonaws.com."
    }
    template IN A pub.cst-public.lab.test {
        match "^pub[.]cst-public[.]lab[.]test[.]$"
        answer "{{ .Name }} 60 IN CNAME gh-lab-public-two.s3.amazonaws.com."
    }
    template IN A files.cst-public.lab.test {
        match "^files[.]cst-public[.]lab[.]test[.]$"
        answer "{{ .Name }} 60 IN CNAME ghlabstore.blob.core.windows.net."
    }
    template IN A media.cst-objects.lab.test {
        match "^media[.]cst-objects[.]lab[.]test[.]$"
        answer "{{ .Name }} 60 IN CNAME gh-lab-objects-only.s3.amazonaws.com."
    }
    template IN A files.cst-objects.lab.test {
        match "^files[.]cst-objects[.]lab[.]test[.]$"
        answer "{{ .Name }} 60 IN CNAME ghlabstore.blob.core.windows.net."
    }
    template IN A media.cst-private.lab.test {
        match "^media[.]cst-private[.]lab[.]test[.]$"
        answer "{{ .Name }} 60 IN CNAME gh-lab-private.s3.amazonaws.com."
    }
    template IN A files.cst-private.lab.test {
        match "^files[.]cst-private[.]lab[.]test[.]$"
        answer "{{ .Name }} 60 IN CNAME ghlabstore.blob.core.windows.net."
    }
    template IN A media.cst-missing.lab.test {
        match "^media[.]cst-missing[.]lab[.]test[.]$"
        answer "{{ .Name }} 60 IN CNAME gh-lab-missing.s3.amazonaws.com."
    }
    template IN A files.cst-missing.lab.test {
        match "^files[.]cst-missing[.]lab[.]test[.]$"
        answer "{{ .Name }} 60 IN CNAME ghlabstore.blob.core.windows.net."
    }
    template IN A gcs.cst-public.lab.test {
        match "^gcs[.]cst-public[.]lab[.]test[.]$"
        answer "{{ .Name }} 60 IN CNAME c.storage.googleapis.com."
    }
    template IN A gcs.cst-objects.lab.test {
        match "^gcs[.]cst-objects[.]lab[.]test[.]$"
        answer "{{ .Name }} 60 IN CNAME c.storage.googleapis.com."
    }
    template IN A gcs.cst-private.lab.test {
        match "^gcs[.]cst-private[.]lab[.]test[.]$"
        answer "{{ .Name }} 60 IN CNAME c.storage.googleapis.com."
    }
    template IN A gcs.cst-missing.lab.test {
        match "^gcs[.]cst-missing[.]lab[.]test[.]$"
        answer "{{ .Name }} 60 IN CNAME c.storage.googleapis.com."
    }
    template IN CAA lab.test {
        match "^lab[.]test[.]$"
        rcode NOERROR
        fallthrough
    }
    forward . 127.0.0.11
}
# ---- third_party_scripts: vendors' domains. The second block answers "does not exist" for the domain itself too.
tp-vendor.test:53 {
    file /zones/tp-vendor.db
}
tp-live.test:53 {
    file /zones/tp-live.db
}
tp-gone.test:53 tp-css.test:53 tp-frame.test:53 tp-preload.test:53 tp-lost.test:53 tp-redeem.test:53 tp-delete.test:53 tp-parked.test:53 old.tp-own.lab.test:53 {
    template IN ANY {
        rcode NXDOMAIN
    }
}
