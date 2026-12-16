.PHONY: demo down

DEMO_DIR := /tmp/omega-id-jag-dex-demo

# `make demo` builds Dex at a pinned commit, runs it as the IdP that
# issues ID-JAGs, and drives the id-jag example's agent against it.
demo:
	@bash $(CURDIR)/run-demo.sh

down:
	@pkill -f '$(DEMO_DIR)/' 2>/dev/null || true
	@rm -rf $(DEMO_DIR)
	@echo "[demo] torn down"
