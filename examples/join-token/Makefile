.PHONY: demo down

DEMO_DIR := /tmp/omega-join-token-demo

# `make demo` runs a control plane under --require-auth, creates a join
# token as the root admin, and starts a node agent that redeems it for
# its own SVID and then authenticates with that SVID.
demo:
	@bash $(CURDIR)/run-demo.sh

down:
	@pkill -f '$(DEMO_DIR)/' 2>/dev/null || true
	@rm -rf $(DEMO_DIR)
	@echo "[demo] torn down"
