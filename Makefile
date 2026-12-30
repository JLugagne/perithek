.PHONY: help docker-build test test-fresh test-mod check fmt-check lint release coverage status sbx-fixtures sbx-worker-init sbx-worker-status test-scripts install-hooks bolis-check cache-info clean-cache

ZIG_VERSION := $(shell tr -d '[:space:]' < .zig-version)
CACHE_DIR   ?= $(if $(PERITHEK_CACHE_DIR),$(PERITHEK_CACHE_DIR),$(HOME)/.cache/perithek)

help:
	@echo "Perithek Zig Build & Test Targets (shared cache: $(CACHE_DIR))"
	@echo "  make docker-build        Build pinned Zig $(ZIG_VERSION) test Docker image"
	@echo "  make test                Run cached modular unit & integration tests"
	@echo "  make test-fresh          Bypass test cache and run all tests fresh (close-out)"
	@echo "  make test-mod MOD=name   Run one domain module (security|config|sandbox|terminal|tui|folders|network|secrets|integration)"
	@echo "  make check               Fast compile & semantic check"
	@echo "  make fmt-check           Verify Zig formatting"
	@echo "  make lint                Run full static Zig + tropis + bolis lint gate"
	@echo "  make release             Build ReleaseSafe binary (TDR-0004)"
	@echo "  make coverage            Generate kcov line coverage under $(CACHE_DIR)/kcov"
	@echo "  make install-hooks       Install tracked .githooks/ (bolis check pre-push hook)"
	@echo "  make bolis-check         Verify docs/project/ topology docs are up to date"
	@echo "  make sbx-fixtures        Capture read-only sbx CLI help fixtures"
	@echo "  make sbx-worker-init     Create/prepare isolated sbx sandbox for opencode --auto"
	@echo "  make sbx-worker-status   Inspect isolated opencode sbx sandbox"
	@echo "  make test-scripts        Run <15s shell script & sprint frontmatter self-tests"
	@echo "  make status S=S-00       Show sprint slice board via fmpath"
	@echo "  make cache-info          Show shared Zig cache directory & disk usage"
	@echo "  make clean-cache         Clear shared local test cache (keeps downloaded global packages)"

docker-build:
	docker build --target test --build-arg ZIG_VERSION=$(ZIG_VERSION) -t perithek-zig-test:$(ZIG_VERSION) -f docker/Dockerfile .

test:
	@scripts/test.sh

test-fresh:
	@scripts/test.sh --fresh

test-mod:
	@test -n "$(MOD)" || (echo "usage: make test-mod MOD=security" >&2; exit 2)
	@scripts/test.sh --module "$(MOD)"

check:
	@scripts/test.sh --check-only

fmt-check:
	@scripts/zig-run.sh build fmt-check

lint:
	@scripts/lint-zig.sh

release:
	@scripts/test.sh --release-check

coverage:
	@scripts/coverage.sh

sbx-fixtures:
	@scripts/sbx-capture-fixtures.sh

sbx-worker-init:
	@scripts/opencode-sbx.sh init

sbx-worker-status:
	@scripts/opencode-sbx.sh status

install-hooks:
	@scripts/install-hooks.sh

bolis-check:
	@bolis check --format md

test-scripts:
	@scripts/test-scripts.sh

status:
	@scripts/status.sh $(S)

cache-info:
	@mkdir -p "$(CACHE_DIR)/zig-global" "$(CACHE_DIR)/zig-local" "$(CACHE_DIR)/kcov"
	@echo "Shared cache root: $(CACHE_DIR)"
	@du -sh "$(CACHE_DIR)/zig-global" "$(CACHE_DIR)/zig-local" "$(CACHE_DIR)/kcov"

clean-cache:
	@rm -rf "$(CACHE_DIR)/zig-local"
	@echo "Cleared $(CACHE_DIR)/zig-local (kept $(CACHE_DIR)/zig-global packages)"
