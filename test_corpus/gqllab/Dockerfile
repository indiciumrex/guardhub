# active_graphql lab (gqllab.py): a real GraphQL engine, graphql-core at an exact version, behind a
# stdlib HTTP server. Lab network only.
FROM python:3.12-alpine3.22@sha256:a190708a2dec1bd18b1decb539f8e8f5407abaa9bf39cacda583f7f8c11db322
RUN pip install --no-cache-dir graphql-core==3.2.14
WORKDIR /app
COPY gqllab.py ./
CMD ["python3", "-I", "/app/gqllab.py", "80"]
