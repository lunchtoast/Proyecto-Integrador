FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .
RUN mkdir -p /app/data /app/certificados
EXPOSE 5002/tcp
CMD ["python", "-u", "app.py"]
