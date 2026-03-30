FROM python:3.12-slim

LABEL maintainer="Javier Colladon"
LABEL description="Cloud Compliance Checker — ISO 27001 & NIST CSF"

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

ENTRYPOINT ["python", "cli.py"]
CMD ["--framework", "all", "--output", "json"]
