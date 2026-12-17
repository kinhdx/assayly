# Image for the report service.
FROM python:3.9-slim
WORKDIR /srv
COPY . .
RUN pip install --no-cache-dir fastapi uvicorn openai anthropic
CMD ["uvicorn", "main:api", "--host", "0.0.0.0"]
