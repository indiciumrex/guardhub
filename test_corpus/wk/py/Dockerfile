# weak_signing_keys lab (app.py): real Flask, Django and PyJWT at exact versions. Lab network only.
FROM python:3.12-alpine3.22@sha256:a190708a2dec1bd18b1decb539f8e8f5407abaa9bf39cacda583f7f8c11db322
RUN pip install --no-cache-dir --no-deps Flask==3.1.3 Django==5.2.20 PyJWT==2.15.1 asgiref==3.14.0 blinker==1.9.0 \
    click==8.5.1 itsdangerous==2.2.0 Jinja2==3.1.6 MarkupSafe==3.0.4 sqlparse==0.6.1 Werkzeug==3.1.9
WORKDIR /app
COPY app.py ./
CMD ["python3", "-I", "/app/app.py"]
