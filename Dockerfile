FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md ./
COPY examples/ ./examples/
COPY src/ ./src/
RUN pip install --no-cache-dir ".[api]"

EXPOSE 8084
CMD ["uvicorn", "mcpshield.api:app", "--host", "0.0.0.0", "--port", "8084"]
