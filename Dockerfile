FROM alpine:edge

RUN apk add --no-cache python3 py3-pip openssl
WORKDIR /app

COPY pqc_audit.py web.py ./
RUN pip3 install --no-cache-dir --break-system-packages rich fastapi uvicorn

EXPOSE 8080
CMD ["python3", "web.py"]
