# graphql_exposure ground truth (oracle_gql_passive.py): the Python standard library only
# (urllib, html.parser), run unmodified. Lab network only.
FROM python:3.12-alpine3.22@sha256:a190708a2dec1bd18b1decb539f8e8f5407abaa9bf39cacda583f7f8c11db322
WORKDIR /o
COPY oracle_gql_passive.py ./
ENTRYPOINT ["python3", "-I", "/o/oracle_gql_passive.py"]
