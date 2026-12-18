.PHONY: demo down

DEMO_DIR := /tmp/omega-azure-msi-demo

# `make demo` boots a mock Microsoft Entra ID / managed-identity token
# endpoint and an omega server wired with --azure-msi-attest, enrolls a
# managed identity with its access token, and proves a token for
# another resource is refused.
demo:
	@bash $(CURDIR)/run-demo.sh

down:
	@-[ -f $(DEMO_DIR)/server.pid ] && kill $$(cat $(DEMO_DIR)/server.pid) 2>/dev/null || true
	@-[ -f $(DEMO_DIR)/entra.pid  ] && kill $$(cat $(DEMO_DIR)/entra.pid)  2>/dev/null || true
	@rm -rf $(DEMO_DIR)
	@echo "[demo] torn down"
