.PHONY: help install test eval paper docker-up docker-down docker-logs clean

# Default target
help:
	@echo "SessionLock Enterprise - Available Commands:"
	@echo ""
	@echo "Development:"
	@echo "  install        - Install dependencies in development mode"
	@echo "  test           - Run unit tests"
	@echo "  lint           - Run linting (ruff, mypy)"
	@echo "  fmt            - Format code (ruff format)"
	@echo ""
	@echo "Evaluation & Research:"
	@echo "  data           - Generate synthetic dataset"
	@echo "  eval           - Run full evaluation (baselines + metrics + figures)"
	@echo "  ablation       - Run ablation study"
	@echo "  paper          - Generate paper figures and tables"
	@echo "  attacks        - Run attack simulator against API"
	@echo ""
	@echo "Docker:"
	@echo "  docker-up      - Start full stack (API, Redis, Postgres, Jaeger, Prometheus, Grafana)"
	@echo "  docker-down    - Stop and remove containers"
	@echo "  docker-logs    - View logs from all services"
	@echo "  docker-build   - Build Docker image"
	@echo ""
	@echo "Utilities:"
	@echo "  clean          - Remove generated files"
	@echo "  reset-db       - Reset database"

# Install dependencies
install:
	/opt/homebrew/bin/python3.11 -m pip install -e .[dev] -q

# Run tests
test:
	/opt/homebrew/bin/python3.11 -m pytest tests/ -v --tb=short

# Linting
lint:
	/opt/homebrew/bin/python3.11 -m ruff check .
	/opt/homebrew/bin/python3.11 -m mypy sessionlock/

# Format code
fmt:
	/opt/homebrew/bin/python3.11 -m ruff format .

# Generate synthetic data
data:
	/opt/homebrew/bin/python3.11 evaluation/datasets/generate_synthetic.py --users 1000 --tenants 10 --sessions 20 --attack-ratio 0.3 --seed 42 --output data/synthetic.parquet

# Run full evaluation
eval:
	/opt/homebrew/bin/python3.11 -m evaluation.experiments.run_all --data data/synthetic.parquet --output results

# Run ablation study
ablation:
	/opt/homebrew/bin/python3.11 -m evaluation.experiments.ablation --data data/synthetic.parquet --output results/ablation

# Generate paper figures/tables
paper: eval ablation
	@echo "Paper assets generated in results/figures/ and results/tables/"

# Run attack simulator
attacks:
	@echo "Starting API server in background..."
	@/opt/homebrew/bin/python3.11 -m sessionlock.api.main &
	@sleep 5
	@/opt/homebrew/bin/python3.11 -m attacks.simulator --url http://localhost:8000 --scenario all --reps 1
	@pkill -f "sessionlock.api.main"

# Docker commands
docker-up:
	docker compose up -d --build

docker-down:
	docker compose down -v

docker-logs:
	docker compose logs -f

docker-build:
	docker compose build

# Database reset
reset-db:
	rm -f instance/*.sqlite3* instance/*.db
	mkdir -p instance

# Clean generated files
clean:
	rm -rf results/
	rm -rf data/*.parquet
	rm -rf instance/*.sqlite3* instance/*.db
	rm -rf __pycache__/
	rm -rf sessionlock/__pycache__/
	rm -rf evaluation/__pycache__/
	rm -rf attacks/__pycache__/
	rm -rf sdk/python/sessionlock_sdk/__pycache__/
	find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
	find . -name "*.pyc" -delete 2>/dev/null || true

# Full pipeline: data -> eval -> paper
all: data eval paper
	@echo "Complete pipeline finished!"