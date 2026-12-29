# The demo dashboard. Keys and logs are created inside the data volume at first start.
FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY veritrace ./veritrace
RUN pip install --no-cache-dir ".[dashboard]" \
    && useradd --create-home veritrace \
    && mkdir /data && chown veritrace /data
USER veritrace
EXPOSE 8700
CMD ["python", "-m", "veritrace.dashboard", "--host", "0.0.0.0", "--data", "/data"]
