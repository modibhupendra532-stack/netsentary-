FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app

COPY requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt

COPY config/settings.yaml config/settings.yaml
COPY src/ src/
COPY training/ training/
COPY run_netsentry.py run_evaluation.py ./

RUN groupadd --system netsentry && useradd --system --gid netsentry netsentry \
    && mkdir -p /app/data && chown netsentry:netsentry /app/data
USER netsentry
CMD ["python", "run_netsentry.py"]
