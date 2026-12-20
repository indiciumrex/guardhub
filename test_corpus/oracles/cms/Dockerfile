# cms_exposure ground truth (oracle_cms.py): Python's standard library only. Lab network only.
FROM python:3.12-alpine3.22@sha256:a190708a2dec1bd18b1decb539f8e8f5407abaa9bf39cacda583f7f8c11db322
WORKDIR /o
COPY oracle_cms.py ./
ENTRYPOINT ["python3", "-I", "-X", "utf8", "/o/oracle_cms.py"]
