# Build from the repository root (needs VulLink-Crawler as well):
#   docker build -f VulLink-Checker/Dockerfile .
FROM python:3.12-slim

RUN useradd --system --uid 10001 --no-create-home checker
WORKDIR /app

COPY VulLink-Crawler /src/VulLink-Crawler
COPY VulLink-Checker /src/VulLink-Checker
RUN pip install --no-cache-dir /src/VulLink-Crawler /src/VulLink-Checker && rm -rf /src

USER checker
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/v1/health')"
CMD ["vullink-checker", "serve", "--host", "0.0.0.0", "--port", "8000"]
