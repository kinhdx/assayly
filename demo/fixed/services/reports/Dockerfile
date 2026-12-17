# Image for the report service.
FROM python:3.13-slim
WORKDIR /srv
COPY . .
RUN pip install --no-cache-dir -r requirements.txt
CMD ["uvicorn", "main:api", "--host", "0.0.0.0"]
