.PHONY: validate test test-urls test-urls-offline precommit changelog release-notes pf-bootstrap install-man

TAG ?=

validate:
	@for script in autosecure.sh scripts/*.sh tests/*.sh tests/manual/*.sh integrations/ansible/tests/test.sh; do bash -n "$$script" || exit 1; done
	shellcheck autosecure.sh scripts/*.sh tests/*.sh tests/manual/*.sh integrations/ansible/tests/test.sh
	$(MAKE) test
	bash tests/test_urls.sh

test:
	python3 -B tests/test_cloudsmith.py
	@for suite in parsing publisher cache feeds policy history nft nft_services xt xt_direction zones bsd_direction; do bash tests/test_$$suite.sh || exit 1; done

test-urls:
	bash tests/test_urls.sh

test-urls-offline:
	AUTOSECURE_SKIP_NETWORK_TESTS=1 bash tests/test_urls.sh

precommit:
	pre-commit run --all-files

changelog:
	bash scripts/generate-changelog.sh > CHANGELOG.md

release-notes:
	@if [ -z "$(TAG)" ]; then echo "Usage: make release-notes TAG=vX.Y.Z"; exit 1; fi
	bash scripts/generate-release-notes.sh "$(TAG)"

pf-bootstrap:
	@if [ "$$(uname -s)" != "Darwin" ]; then \
		echo "pf-bootstrap is only supported on macOS."; \
		exit 1; \
	fi
	sudo touch /etc/pf.anchors/autosecure
	@sudo grep -q '^anchor "autosecure"$$' /etc/pf.conf || \
		echo 'anchor "autosecure"' | sudo tee -a /etc/pf.conf >/dev/null
	@sudo grep -q '^load anchor "autosecure" from "/etc/pf.anchors/autosecure"$$' /etc/pf.conf || \
		echo 'load anchor "autosecure" from "/etc/pf.anchors/autosecure"' | sudo tee -a /etc/pf.conf >/dev/null
	sudo pfctl -nf /etc/pf.conf
	sudo pfctl -f /etc/pf.conf
	sudo pfctl -e
	@echo "pf anchor configured and loaded."

install-man:
	install -d /usr/local/share/man/man8
	install -m 0644 man/autosecure.8 /usr/local/share/man/man8/autosecure.8
	@echo "Installed man page to /usr/local/share/man/man8/autosecure.8"
