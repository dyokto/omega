.PHONY: demo down

DEMO_DIR := /tmp/omega-aws-iid-demo

# `make demo` boots a mock EC2 metadata service and an omega server
# wired with --aws-iid-attest, enrolls the "instance" with its signed
# instance identity document, and proves the same document cannot
# enroll twice.
demo:
	@bash $(CURDIR)/run-demo.sh

down:
	@-[ -f $(DEMO_DIR)/server.pid ] && kill $$(cat $(DEMO_DIR)/server.pid) 2>/dev/null || true
	@-[ -f $(DEMO_DIR)/imds.pid   ] && kill $$(cat $(DEMO_DIR)/imds.pid)   2>/dev/null || true
	@rm -rf $(DEMO_DIR)
	@echo "[demo] torn down"
