.PHONY: demo down

# `make demo` installs the Omega chart into a kind cluster with HTTPS,
# --require-auth and a client CA, and checks requests with and without a
# client certificate, then the same with a cert-manager Certificate.
# Needs Docker, kind, kubectl, helm, curl and openssl.
demo:
	@bash $(CURDIR)/run-demo.sh

down:
	@kind delete cluster --name omega-mtls 2>/dev/null || true
	@echo "[demo] torn down"
