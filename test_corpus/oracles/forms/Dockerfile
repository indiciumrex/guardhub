# form_security ground truth (oracle_forms.mjs): Chromium as Playwright 1.65.1 ships it, in Microsoft's image
# pinned by digest. Lab network only, never shipped.
FROM mcr.microsoft.com/playwright:v1.65.1-noble@sha256:1507cbfc550a63a6b7396791ca4f00df17beb56342d2447b3f106c306f525579
WORKDIR /o
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund --ignore-scripts
COPY oracle_forms.mjs ./
ENTRYPOINT ["node", "/o/oracle_forms.mjs"]
