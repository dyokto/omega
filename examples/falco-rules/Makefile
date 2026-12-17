.PHONY: demo down

# `make demo` validates omega_rules.yaml with falco --validate, then runs
# Falco (privileged, modern eBPF) with only these rules, fires each rule
# from a throwaway container, and checks that omega itself fires none.
# Needs Docker, Go, and a kernel with BTF (5.8+).
demo:
	@bash $(CURDIR)/run-demo.sh

down:
	@docker rm -f omega-falco-demo >/dev/null 2>&1 || true
	@docker rmi ghcr.io/dyokto/omega:falco-demo >/dev/null 2>&1 || true
	@echo "[demo] torn down"
