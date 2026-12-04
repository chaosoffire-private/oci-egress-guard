FROM alpine:3.20
RUN apk add --no-cache nftables jq curl bash iproute2
COPY src/guard.sh /guard.sh
RUN chmod +x /guard.sh
ENTRYPOINT ["/bin/bash", "/guard.sh"]
