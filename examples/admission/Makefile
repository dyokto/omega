.PHONY: demo down

DEMO_DIR := /tmp/omega-admission-demo

# `make demo` runs the Kyverno and Gatekeeper policies against sample
# objects with the upstream CLIs (kyverno test, gator verify; Docker, no
# cluster), then checks the runtime half with Omega's AuthZEN PDP. Needs
# Docker and omega on PATH.
demo:
	@bash $(CURDIR)/run-demo.sh

down:
	@pkill -f '$(DEMO_DIR)/' 2>/dev/null || true
	@rm -rf $(DEMO_DIR)
	@echo "[demo] torn down"
