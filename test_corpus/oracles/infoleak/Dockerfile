# info_leak ground truth (oracle_infoleak.py): Python's standard library only; OWASP ZAP's
# passive rules run in a separate pinned ZAP daemon (oracles/headers/run.sh). Lab network only.
FROM python:3.12-alpine3.22@sha256:a190708a2dec1bd18b1decb539f8e8f5407abaa9bf39cacda583f7f8c11db322
WORKDIR /o
COPY oracle_infoleak.py ./
ENTRYPOINT ["python3", "-I", "-X", "utf8", "/o/oracle_infoleak.py"]
