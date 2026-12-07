FROM python:3.13-alpine
RUN apk add --no-cache postgresql17-client
COPY memhog.py /memhog.py
EXPOSE 8080
CMD ["python3", "-u", "/memhog.py"]
