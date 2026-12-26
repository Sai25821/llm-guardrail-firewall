FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml requirements.txt README.md ./
COPY src ./src
RUN pip install --no-cache-dir -r requirements.txt && pip install --no-cache-dir --no-build-isolation .
ENV PYTHONPATH=/app/src
EXPOSE 8084
CMD ["python", "-m", "llm_firewall", "serve", "--host", "0.0.0.0", "--port", "8084"]
