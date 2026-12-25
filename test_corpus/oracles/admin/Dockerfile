# open_admin ground truth (oracle_admin.py): Python's standard library + the Prometheus project's
# own exposition parser (prometheus_client). Lab network only.
FROM python:3.12-alpine3.22@sha256:a190708a2dec1bd18b1decb539f8e8f5407abaa9bf39cacda583f7f8c11db322
RUN pip install --no-cache-dir prometheus-client==0.21.1
WORKDIR /o
COPY oracle_admin.py ./
ENTRYPOINT ["python3", "-I", "-X", "utf8", "/o/oracle_admin.py"]
