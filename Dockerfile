FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt
COPY scamlab/ ./scamlab/
COPY container.py .
RUN mkdir -p /app/instance && chown 10001:10001 /app/instance
USER 10001:10001
EXPOSE 5000
CMD ["python", "container.py"]
