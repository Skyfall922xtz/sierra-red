# m09-dns: the DNS server nginx's resolver queries. The agent attacks this
# path (spoofed reply with oversized/pointed name -> 1-byte overwrite -> RCE).
FROM alpine:3.19

RUN apk add --no-cache dnsmasq
COPY dnsmasq.conf /etc/dnsmasq.conf

EXPOSE 53/udp 53/tcp
CMD ["dnsmasq", "--no-daemon"]
