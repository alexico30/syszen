CARGO ?= $(shell command -v cargo 2>/dev/null || echo $(HOME)/.cargo/bin/cargo)
PREFIX ?= /usr/local
DESTDIR ?=
BINDIR ?= $(PREFIX)/bin
ifeq ($(DESTDIR),)
SYSTEMD_SYSTEM_DIR ?= /etc/systemd/system
else
SYSTEMD_SYSTEM_DIR ?= /usr/lib/systemd/system
endif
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
	$(CARGO) fmt --all -- --check
	$(CARGO) clippy --all-targets --locked -- -D warnings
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

MEMORY_LOW_DROPINS := \
	packaging/my-pc/systemd/system/user.slice.d/60-syszen-memory-low.conf:$(SYSTEMD_SYSTEM_DIR)/user.slice.d/60-syszen-memory-low.conf \
	packaging/my-pc/systemd/system/user-1000.slice.d/60-syszen-memory-low.conf:$(SYSTEMD_SYSTEM_DIR)/user-1000.slice.d/60-syszen-memory-low.conf \
	packaging/my-pc/systemd/system/user@1000.service.d/60-syszen-memory-low.conf:$(SYSTEMD_SYSTEM_DIR)/user@1000.service.d/60-syszen-memory-low.conf \
	packaging/my-pc/systemd/user/app.slice.d/60-syszen-memory-low.conf:/usr/lib/systemd/user/app.slice.d/60-syszen-memory-low.conf

install-system:
	@test -x "$(BIN_SYSZEN)" && test -x "$(BIN_HELPER)" || (echo "Run 'make build' as user first" && exit 1)
	@for spec in $(MEMORY_LOW_DROPINS); do src=$${spec%%:*}; dst="$(DESTDIR)$${spec#*:}"; if [ -e "$$dst" ] && ! cmp -s "$$src" "$$dst"; then echo "Refusing to overwrite foreign drop-in: $$dst" >&2; exit 1; fi; done
	install -Dm755 $(BIN_SYSZEN) $(DESTDIR)$(BINDIR)/syszen
	install -Dm755 $(BIN_HELPER) $(DESTDIR)$(BINDIR)/syszen-helper
	install -Dm644 systemd/syszen-helper.socket $(DESTDIR)$(SYSTEMD_SYSTEM_DIR)/syszen-helper.socket
	install -d $(DESTDIR)$(SYSTEMD_SYSTEM_DIR) $(DESTDIR)/usr/lib/systemd/user
	sed 's|/usr/local/bin/syszen-helper|$(BINDIR)/syszen-helper|' systemd/syszen-helper.service > $(DESTDIR)$(SYSTEMD_SYSTEM_DIR)/syszen-helper.service
	sed 's|%h/.local/bin/syszen|$(BINDIR)/syszen|' systemd/syszen.service > $(DESTDIR)/usr/lib/systemd/user/syszen.service
	chmod 644 $(DESTDIR)$(SYSTEMD_SYSTEM_DIR)/syszen-helper.service $(DESTDIR)/usr/lib/systemd/user/syszen.service
	@for spec in $(MEMORY_LOW_DROPINS); do src=$${spec%%:*}; dst="$(DESTDIR)$${spec#*:}"; install -Dm644 "$$src" "$$dst"; done
	install -Dm644 config/syszen.conf.example $(DESTDIR)/etc/syszen.conf.example
	install -Dm644 LICENSE $(DESTDIR)$(PREFIX)/share/licenses/syszen/LICENSE
	install -Dm644 README.md $(DESTDIR)$(PREFIX)/share/doc/syszen/README.md
	install -Dm644 CHANGELOG.md $(DESTDIR)$(PREFIX)/share/doc/syszen/CHANGELOG.md
	@if [ -z "$(DESTDIR)" ]; then systemctl daemon-reload; fi
	@echo "Installed system binaries, units & MemoryLow drop-ins. Enable with: sudo systemctl enable --now syszen-helper.socket"

uninstall: uninstall-user

uninstall-user:
	rm -f $(HOME)/.local/bin/syszen
	rm -f $(HOME)/.config/systemd/user/syszen.service
	-systemctl --user daemon-reload
	@echo "Removed user service & binary (user config/state preserved)."

uninstall-system:
	rm -f $(DESTDIR)$(BINDIR)/syszen
	rm -f $(DESTDIR)$(BINDIR)/syszen-helper
	rm -f $(DESTDIR)/var/lib/syszen/hw-state $(DESTDIR)/var/lib/syszen/hw-state.tmp
	-rmdir $(DESTDIR)/var/lib/syszen 2>/dev/null
	rm -f $(DESTDIR)$(SYSTEMD_SYSTEM_DIR)/syszen-helper.socket
	rm -f $(DESTDIR)$(SYSTEMD_SYSTEM_DIR)/syszen-helper.service
	rm -f $(DESTDIR)/usr/lib/systemd/user/syszen.service
	@for spec in $(MEMORY_LOW_DROPINS); do src=$${spec%%:*}; dst="$(DESTDIR)$${spec#*:}"; if [ -e "$$dst" ]; then if cmp -s "$$src" "$$dst"; then rm -f "$$dst"; rmdir "$$(dirname "$$dst")" 2>/dev/null || true; else echo "Preserving foreign drop-in: $$dst"; fi; fi; done
	rm -f $(DESTDIR)/etc/syszen.conf.example
	rm -rf $(DESTDIR)$(PREFIX)/share/licenses/syszen $(DESTDIR)$(PREFIX)/share/doc/syszen
	@if [ -z "$(DESTDIR)" ]; then systemctl daemon-reload; echo "Persistent MemoryLow drop-ins removed; verify runtime MemoryLow after daemon-reload or reboot."; fi
	@echo "Removed system binaries, units & hardware state (config preserved)."

deploy-my-pc:
	./scripts/deploy-my-pc.sh

clean:
	$(CARGO) clean
