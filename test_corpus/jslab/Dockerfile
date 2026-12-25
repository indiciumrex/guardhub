# js_libraries lab content (ADR-0007): the libraries' real distribution files, from npm at
# exact versions (npm checks each tarball's registry integrity), baked into an nginx image.
# Nothing third-party is committed. One directory per js-*.lab.test target (nginx/js.conf).
FROM node:22.11.0-alpine AS fetch
WORKDIR /pkg
RUN npm pack --silent jquery@1.12.4 jquery@3.7.1 bootstrap@3.3.7 moment@2.18.1 \
  underscore@1.12.0 jquery-validation@1.19.2 axios@0.21.0 chart.js@2.9.3 select2@4.0.5 \
  markdown-it@12.3.0 ua-parser-js@0.7.21 jszip@3.1.5 datatables.net@1.10.20 video.js@7.13.3 \
  quill@1.3.7 swiper@6.4.0 react-dom@16.4.0 bootstrap-select@1.13.5 highcharts@7.1.0 \
  underscore@1.13.9 jquery-validation@1.23.0 axios@1.23.0 chart.js@4.6.4 select2@4.2.0 jszip@3.10.2 \
 && for f in *.tgz; do mkdir -p "x/${f%.tgz}" && tar -xzf "$f" -C "x/${f%.tgz}"; done
COPY build.sh /build.sh
RUN sh /build.sh /pkg/x /srv/js

FROM nginx:1.27-alpine
COPY --from=fetch /srv/js /srv/js
