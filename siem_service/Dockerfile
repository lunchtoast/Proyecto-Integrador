FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY collector.py .
RUN mkdir -p /app/logs

EXPOSE 5514/udp 5001/tcp
CMD ["python", "-u", "collector.py"]
