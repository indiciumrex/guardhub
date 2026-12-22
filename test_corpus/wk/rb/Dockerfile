# weak_signing_keys lab (app.rb): the real Rack::Session::Cookie of Rack 2.2 on WEBrick. Lab network only.
FROM ruby:3.4-alpine@sha256:9dcabcff41be1383e226da7504827406e535d3b694763881608240759dc68cdc
RUN gem install --no-document rack:2.2.26 webrick:1.9.2
WORKDIR /app
COPY app.rb ./
USER nobody
CMD ["ruby", "/app/app.rb"]
