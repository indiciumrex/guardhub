# oidc_config ground truth (oracle_oidc.py): jwcrypto and cryptography (OpenSSL), both pinned. Lab network only.
FROM python:3.12-alpine3.22@sha256:a190708a2dec1bd18b1decb539f8e8f5407abaa9bf39cacda583f7f8c11db322
RUN pip install --no-cache-dir jwcrypto==1.6.4 cryptography==51.0.1
WORKDIR /o
COPY oracle_oidc.py ./
ENTRYPOINT ["python3", "-I", "-X", "utf8", "/o/oracle_oidc.py"]
