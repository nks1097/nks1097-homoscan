# docker build -t nks1097-homoscan .
# docker build -t nks1097-homoscan:phash --build-arg phash=1 .

FROM debian:stable-slim
LABEL maintainer="Natanael Krindges (@nks1097)"

WORKDIR /opt/homoscan

ARG phash

RUN apt-get update && \
export DEBIAN_FRONTEND=noninteractive && \
apt-get install -y --no-install-recommends python3-dnspython python3-tld python3-geoip python3-idna ca-certificates && \
apt-get install -y python3-ssdeep python3-tlsh && \
if [ -n "$phash" ]; then apt-get install -y --no-install-recommends python3-pil python3-selenium chromium-driver; fi && \
apt-get autoremove -y && \
apt-get clean && \
rm -rf /var/lib/apt/lists/*

COPY homoscan.py /opt/homoscan/
COPY dictionaries /opt/homoscan/dictionaries/

ENTRYPOINT ["python3", "./homoscan.py"]
