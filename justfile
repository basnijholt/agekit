docs_pages := "docs/index.md docs/getting-started.md docs/commands.md docs/cli-reference.md docs/configuration.md docs/security.md"

# List available recipes
default:
    @just --list

# Install the development and documentation dependencies
install:
    uv sync --locked --group dev --group docs

# Test against real age tools
test:
    nix shell nixpkgs#age --command uv run pytest -vv

# Run all lint, type, and documentation hooks
lint:
    uv run pre-commit run --all-files

# Install the Git pre-commit hook
pre-commit:
    uv run pre-commit install

# Regenerate the documentation and build the site
docs: docs-refresh
    uv run --group docs zensical build

# Regenerate the documentation and serve the site locally
docs-serve: docs-refresh
    uv run --group docs zensical serve

[private]
docs-refresh:
    uv run --group docs markdown-code-runner {{docs_pages}}

# Remove build artifacts and caches
clean:
    rm -rf .pytest_cache .mypy_cache .ruff_cache .coverage htmlcov build dist site src/*.egg-info
    find src tests -type d -name __pycache__ -prune -exec rm -rf {} +
