PYTHON ?= .venv/bin/python
UVICORN ?= .venv/bin/uvicorn
PYTEST ?= .venv/bin/pytest
HOST ?= 127.0.0.1
PORT ?= 8000

.PHONY: setup init-db run test benchmark demo clean

setup:
	python3.12 -m venv .venv || python3 -m venv .venv
	$(PYTHON) -m pip install -r requirements.txt

init-db:
	$(PYTHON) -m src.backend.database.init_db

run:
	@if [ ! -f "$(PYTHON)" ]; then $(MAKE) setup; fi
	$(PYTHON) -m src.backend.database.init_db
	@echo "============================================================"
	@echo "  VOICEGUARD starting at http://$(HOST):$(PORT)"
	@echo "  API Swagger Docs:    http://$(HOST):$(PORT)/docs"
	@echo "============================================================"
	$(UVICORN) src.backend.main:app --host $(HOST) --port $(PORT)

test:
	$(PYTEST) -v

benchmark:
	$(PYTHON) scripts/benchmark.py

demo:
	$(PYTHON) scripts/generate_data.py
	$(PYTHON) -m src.backend.database.init_db

clean:
	rm -rf .pytest_cache .hypothesis data/voiceguard.db* __pycache__
	find . -type d -name "__pycache__" -exec rm -rf {} +
