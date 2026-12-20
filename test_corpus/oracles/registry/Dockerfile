# domain_registration and third_party_scripts ground truth (oracle_registry.py): whoisit (BSD), html5lib (MIT), curl and
# BIND's dig. Lab network only.
FROM python:3.12-alpine3.22@sha256:a190708a2dec1bd18b1decb539f8e8f5407abaa9bf39cacda583f7f8c11db322
RUN apk add --no-cache bind-tools curl && pip install --no-cache-dir whoisit==4.1.0 html5lib==1.1
WORKDIR /o
COPY oracle_registry.py ./
ENTRYPOINT ["python3", "-I", "-X", "utf8", "/o/oracle_registry.py"]
