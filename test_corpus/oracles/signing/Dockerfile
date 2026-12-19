# weak_signing_keys ground truth (oracle_signing.py): badsecrets (AGPL-3.0), unmodified and pinned, run as a
# separate tool; none of its code or key lists is in this repository. Lab network only.
FROM python:3.12-alpine3.22@sha256:a190708a2dec1bd18b1decb539f8e8f5407abaa9bf39cacda583f7f8c11db322
RUN pip install --no-cache-dir --no-deps --only-binary=:all: badsecrets==1.3.0 blasthttp==0.10.1 colorama==0.4.6 \
    Django==5.2.20 flask-unsign==1.2.1 pycryptodome==4.8.0 PyJWT==2.15.1 yara-python==4.5.4 asgiref==3.14.0 \
    cryptography==51.0.1 cffi==2.1.1 pycparser==3.12 sqlparse==0.6.1 Flask==3.1.3 itsdangerous==2.2.0 \
    MarkupSafe==3.0.4 Werkzeug==3.1.9 requests==2.34.2 blinker==1.9.0 certifi==2026.11.20 \
    charset-normalizer==3.5.3 click==8.5.1 idna==3.22 Jinja2==3.1.6 urllib3==2.8.1
WORKDIR /o
COPY oracle_signing.py ./
ENTRYPOINT ["python3", "-I", "-X", "utf8", "/o/oracle_signing.py"]
