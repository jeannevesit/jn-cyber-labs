FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 JN_NEXUS_DATA_DIR=/app/data
WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir '.[web]' && \
    useradd --system --uid 10001 nexus && \
    install -o nexus -g nexus -d /app/data

COPY scripts/Collect-WindowsPatchReport.ps1 ./scripts/Collect-WindowsPatchReport.ps1

COPY docs ./docs
COPY labs/traffic-lab/samples ./labs/traffic-lab/samples

USER nexus
CMD ["python", "-m", "uvicorn", "jn_nexus.app:app", "--host", "0.0.0.0", "--port", "8000", "--app-dir", "src"]
