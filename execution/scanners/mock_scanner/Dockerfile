# Approved deterministic mock scanner image (non-root, read-only friendly, zero network)
# Build locally with:
#   docker build -t cybersentinel/mock-scanner:1.0.0 execution/scanners/mock_scanner
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /scanner
COPY --chown=65532:65532 scanner.py /scanner/scanner.py

USER 65532:65532

ENTRYPOINT ["python3", "/scanner/scanner.py"]
