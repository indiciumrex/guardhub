# security_txt ground truth (oracle_securitytxt.py): sectxt, the RFC 9116 parser of the Dutch
# Digital Trust Center that Internet.nl uses, unmodified and pinned. Lab network only.
FROM python:3.12-alpine3.22@sha256:a190708a2dec1bd18b1decb539f8e8f5407abaa9bf39cacda583f7f8c11db322
RUN pip install --no-cache-dir --no-deps sectxt==0.9.8 PGPy-dtc==0.1.1 cryptography==51.0.1 cffi==2.1.1 \
    pycparser==3.12 pyasn1==0.6.5 python-dateutil==4.0.0 langcodes==3.5.1 validators==0.36.0 requests==2.34.2 \
    urllib3==2.8.1 idna==3.22 certifi==2026.11.20 charset-normalizer==3.5.3
WORKDIR /o
COPY oracle_securitytxt.py ./
ENTRYPOINT ["python3", "-I", "/o/oracle_securitytxt.py"]
