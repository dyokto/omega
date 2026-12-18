.PHONY: demo down

DEMO_DIR := /tmp/omega-agent-scope-demo

# `make demo` runs a control plane with --require-auth and --agent-scope
# and a node agent that authenticates with its own SVID, then shows a
# workload getting its SVIDs through the agent and every request outside
# the scope refused and audited.
demo:
	@bash $(CURDIR)/run-demo.sh

down:
	@pkill -f '$(DEMO_DIR)/' 2>/dev/null || true
	@rm -rf $(DEMO_DIR)
	@echo "[demo] torn down"
