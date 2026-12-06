#!/bin/sh
# Lab containers for cloud_storage in Azurite. The connection string uses Azurite's well-known,
# publicly documented development account key (Azurite README, "Default Storage Account"): not a
# secret. public-list allows anonymous listing (container), objects-only allows reading named blobs
# only (blob), private allows nothing (off); "missing" is never created.
set -eu
CS="DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey=Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==;BlobEndpoint=http://azurite.lab.test:10000/devstoreaccount1;"
i=0; until az storage container list --connection-string "$CS" -o none 2>/tmp/az.err; do i=$((i+1)); [ $i -lt 90 ] || { tail -5 /tmp/az.err; exit 1; }; sleep 2; done
echo "lab object" > /tmp/readme.txt
for pair in public-list:container objects-only:blob private:off; do
  c=${pair%%:*}; level=${pair#*:}
  az storage container create --name "$c" --public-access "$level" --connection-string "$CS" -o none
  az storage blob upload --container-name "$c" --name lab/readme.txt --file /tmp/readme.txt --overwrite --connection-string "$CS" -o none
done
echo "azurite lab containers ready"
