# exposed_services ground truth (oracle_services.py): the products' own client libraries, pinned.
# Lab network only.
FROM python:3.12-alpine3.22@sha256:a190708a2dec1bd18b1decb539f8e8f5407abaa9bf39cacda583f7f8c11db322
RUN pip install --no-cache-dir redis==5.2.1 pymemcache==4.0.0 pymongo==4.10.1 docker==7.1.0
WORKDIR /o
COPY oracle_services.py ./
ENTRYPOINT ["python3", "-I", "/o/oracle_services.py"]
