FROM busybox:1.37.0
COPY probe.sh /probe.sh
EXPOSE 8080
CMD ["sh", "/probe.sh"]
