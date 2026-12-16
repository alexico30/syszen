CARGO ?= $(shell command -v cargo 2>/dev/null || echo $(HOME)/.cargo/bin/cargo)
PREFIX ?= /usr/local
DESTDIR ?=
BINDIR ?= $(PREFIX)/bin
OPT_NATIVE ?= 0

ifeq ($(OPT_NATIVE),1)
export RUSTFLAGS := -C target-cpu=native $(RUSTFLAGS)
endif

BIN_SYSZEN = target/release/syszen
BIN_HELPER = target/release/syszen-helper

.PHONY: all build test check install install-user install-applet install-system uninstall uninstall-user uninstall-applet uninstall-system deploy-my-pc clean

all: build

build:
	$(CARGO) build --release --locked

test:
	$(CARGO) test --all-targets --locked

check:
	$(CARGO) fmt --all -- --check || true
	$(CARGO) test --all-targets --locked

install: install-user

install-user: build
	install -Dm755 $(BIN_SYSZEN) $(HOME)/.local/bin/syszen
	install -Dm644 systemd/syszen.service $(HOME)/.config/systemd/user/syszen.service
	-systemctl --user daemon-reload
	@echo "Installed user daemon. Enable with: systemctl --user enable --now syszen.service"

install-applet:
	install -Dm644 packaging/cinnamon/syszen@local/metadata.json $(HOME)/.local/share/cinnamon/applets/syszen@local/metadata.json
	install -Dm644 packaging/cinnamon/syszen@local/applet.js $(HOME)/.local/share/cinnamon/applets/syszen@local/applet.js
	@echo "Installed Cinnamon applet -> System Settings -> Applets -> syszen Live Telemetry"

uninstall-applet:
	rm -rf $(HOME)/.local/share/cinnamon/applets/syszen@local

install-system:
	@test -x "$(BIN_SYSZEN)" && test -x "$(BIN_HELPER)" || (echo "Run 'make build' as user first" && exit 1)
	install -Dm755 $(BIN_SYSZEN) $(DESTDIR)$(BINDIR)/syszen
	install -Dm755 $(BIN_HELPER) $(DESTDIR)$(BINDIR)/syszen-helper
	install -Dm644 systemd/syszen-helper.socket $(DESTDIR)/etc/systemd/system/syszen-helper.socket
	install -Dm644 systemd/syszen-helper.service $(DESTDIR)/etc/systemd/system/syszen-helper.service
	@if [ -z "$(DESTDIR)" ]; then systemctl daemon-reload; fi
	@echo "Installed system binaries. Enable with: sudo systemctl enable --now syszen-helper.socket"

uninstall: uninstall-user

uninstall-user:
	rm -f $(HOME)/.local/bin/syszen
	rm -f $(HOME)/.config/systemd/user/syszen.service
	-systemctl --user daemon-reload
	@echo "Removed user service & binary (user config/state preserved)."

uninstall-system:
	rm -f $(DESTDIR)$(BINDIR)/syszen
	rm -f $(DESTDIR)$(BINDIR)/syszen-helper
	rm -f $(DESTDIR)/etc/systemd/system/syszen-helper.socket
	rm -f $(DESTDIR)/etc/systemd/system/syszen-helper.service
	@if [ -z "$(DESTDIR)" ]; then systemctl daemon-reload; fi
	@echo "Removed system binaries & units (config preserved)."

deploy-my-pc:
	./scripts/deploy-my-pc.sh

clean:
	$(CARGO) clean
