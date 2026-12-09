FROM python:3.12-slim

WORKDIR /app

# System dependencies for trafilatura, playwright, lxml
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    g++ \
    libxml2-dev \
    libxslt-dev \
    && rm -rf /var/lib/apt/lists/*

# Copy and install Python dependencies first (layer caching)
COPY pyproject.toml .
RUN pip install --no-cache-dir -e "." 2>/dev/null || pip install --no-cache-dir \
    httpx \
    beautifulsoup4 \
    trafilatura \
    ioc-fanger \
    openai \
    langgraph \
    langchain-core \
    sqlalchemy \
    pydantic \
    pydantic-settings \
    python-dotenv \
    mcp \
    python-dateutil \
    pyzipper \
    aiofiles \
    uvicorn \
    anyio

# Copy application code
COPY backend/ ./backend/

# Create non-root user for security
RUN useradd -m -u 1000 huntdesk && chown -R huntdesk:huntdesk /app
USER huntdesk

EXPOSE 8765

ENV PYTHONPATH=/app

CMD ["python", "-m", "backend.mcp"]
