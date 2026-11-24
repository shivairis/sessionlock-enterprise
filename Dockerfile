# Multi-stage build for SessionLock Enterprise
FROM python:3.11-slim as builder

# Install build dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libpq-dev \
    && rm -rf /var/lib/apt/lists/*

# Create virtual environment
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

# Install Python dependencies
WORKDIR /build
COPY . .
RUN python -m pip install --no-cache-dir '.[dev]' && python -m pip install --no-cache-dir -r demo_app/requirements.txt

# Production stage
FROM python:3.11-slim as production

# Install runtime dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq5 \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Copy virtual environment from builder
COPY --from=builder /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

# Create non-root user
RUN groupadd -r sessionlock && useradd -r -g sessionlock sessionlock

# Set working directory
WORKDIR /app

# Copy application code
COPY --chown=sessionlock:sessionlock . .

# Create instance directory
RUN mkdir -p /app/instance /app/data && chown -R sessionlock:sessionlock /app

# Switch to non-root user
USER sessionlock

# Expose port
EXPOSE 8000

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "import httpx; httpx.get('http://localhost:${PORT:-8000}/health', timeout=5)"

# Default command - run the risk API and the demo console together. The console
# uses the documented integration endpoints and calls the API over localhost.
RUN chmod +x /app/deploy/start_render.sh
WORKDIR /app
CMD ["/app/deploy/start_render.sh"]
