FROM python:3.13-alpine
COPY probe.py /probe.py
# Build-host check (runner hardening H6/H7): what a build step may load. Printed to the build log.
RUN python3 /probe.py --build || true
EXPOSE 8080
CMD ["python3", "-u", "/probe.py"]
