VENV ?= .venv
PYTHON ?= python3

.PHONY: venv install test test-unit coverage lint typecheck format run clean

venv:
	$(PYTHON) -m venv $(VENV)

install: venv
	$(VENV)/bin/python -m pip install --upgrade pip
	$(VENV)/bin/pip install -e ".[dev]"

test:
	$(VENV)/bin/pytest

test-unit:
	$(VENV)/bin/pytest -m "not integration"

coverage:
	$(VENV)/bin/pytest --cov=nsv --cov-report=term-missing --cov-fail-under=85

lint:
	$(VENV)/bin/ruff check nsv tests
	$(VENV)/bin/ruff format --check nsv tests

typecheck:
	$(VENV)/bin/mypy nsv

format:
	$(VENV)/bin/ruff check --fix nsv tests
	$(VENV)/bin/ruff format nsv tests

run:
	$(VENV)/bin/uvicorn nsv.api.app:app --reload

clean:
	rm -rf $(VENV) .pytest_cache .mypy_cache .ruff_cache
