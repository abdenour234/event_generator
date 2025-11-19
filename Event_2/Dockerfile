FROM python:3.11-slim

WORKDIR /app

# Copy requirements
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application files
COPY stream_server.py .

# Expose port
EXPOSE 8081

# Run the stream server
CMD ["python", "-u", "stream_server.py"]
