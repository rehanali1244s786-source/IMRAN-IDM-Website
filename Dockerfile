FROM python:3.12-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1 IMRAN_BIND=0.0.0.0 IMRAN_DB=/data/activation.sqlite3
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY server.py storefront.py ./
COPY public/ ./public/
CMD ["python", "server.py"]
