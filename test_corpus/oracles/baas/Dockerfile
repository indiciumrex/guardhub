# baas_config ground truth (oracle_baas.py): curl, Python's HTML parser and PyJWT (pinned),
# applying Supabase's and Firebase's documented key formats. No request ever leaves the lab network.
FROM python:3.12-alpine3.22@sha256:a190708a2dec1bd18b1decb539f8e8f5407abaa9bf39cacda583f7f8c11db322
RUN apk add --no-cache curl && pip install --no-cache-dir PyJWT==2.15.1
WORKDIR /o
COPY oracle_baas.py ./
ENTRYPOINT ["python3", "/o/oracle_baas.py"]
