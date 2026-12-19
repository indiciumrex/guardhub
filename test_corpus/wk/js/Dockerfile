# weak_signing_keys lab (app.js): real Express middleware at the locked versions. Lab network only.
FROM node:22-alpine@sha256:0a7108bf6c7bf5de370ffb1a3ed6be93d405b43ff159f681a8d18c0e2bc2e402
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY app.js ./
USER node
CMD ["node", "/app/app.js"]
