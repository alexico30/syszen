CARGO ?= "$(or $(shell command -v cargo 2>/dev/null),$(HOME)/.cargo/bin/cargo)"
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

ifeq ($(wildcard Cargo.toml),)
RELEASE_BIN_DIR = .
INSTALL_SYSTEM_HINT = Re-extract the release archive and check that all three binaries are executable
else
RELEASE_BIN_DIR = target/release
INSTALL_SYSTEM_HINT = Run 'make build' as user first
endif

BIN_SYSZEN = $(RELEASE_BIN_DIR)/syszen
BIN_HELPER = $(RELEASE_BIN_DIR)/syszen-helper
BIN_NET_HELPER = $(RELEASE_BIN_DIR)/syszen-net-helper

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
	install -Dm755 "$(BIN_SYSZEN)" "$(HOME)/.local/bin/syszen"
	install -Dm644 systemd/syszen.service "$(HOME)/.config/systemd/user/syszen.service"
	-systemctl --user daemon-reload
	@echo "Installed user daemon. Enable with: systemctl --user enable --now syszen.service"

APPLET_SOURCE := packaging/cinnamon/syszen@local
APPLET_DIR = $(HOME)/.local/share/cinnamon/applets/syszen@local

install-applet:
	install -Dm644 "$(APPLET_SOURCE)/metadata.json" "$(APPLET_DIR)/metadata.json"
	install -Dm644 "$(APPLET_SOURCE)/applet.js" "$(APPLET_DIR)/applet.js"
	@echo "Installed Cinnamon applet -> System Settings -> Applets -> syszen Live Telemetry"

uninstall-applet:
	@set -e; \
	if [ -L "$(APPLET_DIR)" ]; then exit 0; fi; \
	for file in metadata.json applet.js; do \
		dst="$(APPLET_DIR)/$$file"; \
		if [ ! -L "$$dst" ] && [ -f "$$dst" ] && cmp -s "$(APPLET_SOURCE)/$$file" "$$dst"; then \
			rm -f -- "$$dst"; \
		fi; \
	done; \
	rmdir -- "$(APPLET_DIR)" 2>/dev/null || :

MEMORY_LOW_DROPINS := \
	packaging/my-pc/systemd/system/user.slice.d/60-syszen-memory-low.conf:$(SYSTEMD_SYSTEM_DIR)/user.slice.d/60-syszen-memory-low.conf \
	packaging/my-pc/systemd/system/user-1000.slice.d/60-syszen-memory-low.conf:$(SYSTEMD_SYSTEM_DIR)/user-1000.slice.d/60-syszen-memory-low.conf \
	packaging/my-pc/systemd/system/user@1000.service.d/60-syszen-memory-low.conf:$(SYSTEMD_SYSTEM_DIR)/user@1000.service.d/60-syszen-memory-low.conf \
	packaging/my-pc/systemd/user/app.slice.d/60-syszen-memory-low.conf:/usr/lib/systemd/user/app.slice.d/60-syszen-memory-low.conf

HELPER_SOCKETS := syszen-helper.socket syszen-net-helper.socket
HELPER_SERVICES := syszen-helper.service syszen-net-helper.service

# Stop activation before stopping the services. Missing units are normal on a
# fresh install, but every unit must be confirmed stopped before changing files.
define stop-and-check-helpers
	systemctl stop $(HELPER_SOCKETS) 2>/dev/null || :; \
	systemctl stop $(HELPER_SERVICES) 2>/dev/null || :; \
	for unit in $(HELPER_SOCKETS) $(HELPER_SERVICES); do \
		status=0; \
		state=$$(systemctl is-active "$$unit") || status=$$?; \
		case "$$status:$$state" in \
			3:inactive|3:failed|4:inactive|4:unknown) ;; \
			*) printf 'Cannot confirm %s is stopped (%s, exit %s); aborting.\n' "$$unit" "$$state" "$$status" >&2; exit 1 ;; \
		esac; \
	done; \
	for journal in /var/lib/syszen/hw-state /var/lib/syszen/net-state; do \
		if [ -e "$$journal" ] || [ -L "$$journal" ]; then \
			printf 'Rollback journal remains at %s; resolve rollback before continuing.\n' "$$journal" >&2; \
			exit 1; \
		fi; \
	done
endef

install-system:
	@test -x "$(BIN_SYSZEN)" && test -x "$(BIN_HELPER)" && test -x "$(BIN_NET_HELPER)" || (echo "$(INSTALL_SYSTEM_HINT)" && exit 1)
	@for spec in $(MEMORY_LOW_DROPINS); do src=$${spec%%:*}; dst="$(DESTDIR)$${spec#*:}"; if [ -e "$$dst" ] && ! cmp -s "$$src" "$$dst"; then echo "Refusing to overwrite foreign drop-in: $$dst" >&2; exit 1; fi; done
	@set -e; \
	active_sockets=; \
	if [ -z "$(DESTDIR)" ]; then \
		for socket in $(HELPER_SOCKETS); do \
			status=0; \
			systemctl is-active --quiet "$$socket" || status=$$?; \
			case "$$status" in \
				0) active_sockets="$$active_sockets $$socket" ;; \
				3|4) ;; \
				*) printf 'Cannot check %s (exit %s); aborting.\n' "$$socket" "$$status" >&2; exit 1 ;; \
			esac; \
		done; \
		$(stop-and-check-helpers); \
	fi; \
	install -Dm755 "$(BIN_SYSZEN)" "$(DESTDIR)$(BINDIR)/syszen"; \
	install -Dm755 "$(BIN_HELPER)" "$(DESTDIR)$(BINDIR)/syszen-helper"; \
	install -Dm755 "$(BIN_NET_HELPER)" "$(DESTDIR)$(BINDIR)/syszen-net-helper"; \
	install -Dm644 systemd/syszen-helper.socket "$(DESTDIR)$(SYSTEMD_SYSTEM_DIR)/syszen-helper.socket"; \
	install -Dm644 systemd/syszen-net-helper.socket "$(DESTDIR)$(SYSTEMD_SYSTEM_DIR)/syszen-net-helper.socket"; \
	install -Dm644 systemd/syszen-net.sysusers "$(DESTDIR)/usr/lib/sysusers.d/syszen-net.conf"; \
	install -d "$(DESTDIR)$(SYSTEMD_SYSTEM_DIR)" "$(DESTDIR)/usr/lib/systemd/user"; \
	sed 's|/usr/local/bin/syszen-helper|$(BINDIR)/syszen-helper|' systemd/syszen-helper.service > "$(DESTDIR)$(SYSTEMD_SYSTEM_DIR)/syszen-helper.service"; \
	sed 's|/usr/local/bin/syszen-net-helper|$(BINDIR)/syszen-net-helper|' systemd/syszen-net-helper.service > "$(DESTDIR)$(SYSTEMD_SYSTEM_DIR)/syszen-net-helper.service"; \
	sed 's|%h/.local/bin/syszen|$(BINDIR)/syszen|' systemd/syszen.service > "$(DESTDIR)/usr/lib/systemd/user/syszen.service"; \
	chmod 644 "$(DESTDIR)$(SYSTEMD_SYSTEM_DIR)/syszen-helper.service" "$(DESTDIR)$(SYSTEMD_SYSTEM_DIR)/syszen-net-helper.service" "$(DESTDIR)/usr/lib/systemd/user/syszen.service"; \
	for spec in $(MEMORY_LOW_DROPINS); do src=$${spec%%:*}; dst="$(DESTDIR)$${spec#*:}"; install -Dm644 "$$src" "$$dst"; done; \
	install -Dm644 config/syszen.conf.example "$(DESTDIR)/etc/syszen.conf.example"; \
	install -Dm644 LICENSE "$(DESTDIR)$(PREFIX)/share/licenses/syszen/LICENSE"; \
	install -Dm644 README.md "$(DESTDIR)$(PREFIX)/share/doc/syszen/README.md"; \
	install -Dm644 CHANGELOG.md "$(DESTDIR)$(PREFIX)/share/doc/syszen/CHANGELOG.md"; \
	if [ -z "$(DESTDIR)" ]; then \
		systemd-sysusers /usr/lib/sysusers.d/syszen-net.conf; \
		systemctl daemon-reload; \
		if [ -n "$$active_sockets" ]; then \
			systemctl start $$active_sockets; \
		fi; \
	fi
	@echo "Installed system binaries, units, MemoryLow drop-ins & network helper. Add your user to the syszen-net and syszen-hw groups, re-login, then enable with: sudo systemctl enable --now syszen-helper.socket syszen-net-helper.socket"

uninstall: uninstall-user

uninstall-user:
	rm -f "$(HOME)/.local/bin/syszen"
	rm -f "$(HOME)/.config/systemd/user/syszen.service"
	-systemctl --user daemon-reload
	@echo "Removed user service & binary (user config/state preserved)."

uninstall-system:
	@if [ -z "$(DESTDIR)" ]; then \
		$(stop-and-check-helpers); \
		systemctl disable $(HELPER_SOCKETS) $(HELPER_SERVICES) 2>/dev/null || :; \
	fi
	rm -f "$(DESTDIR)$(BINDIR)/syszen"
	rm -f "$(DESTDIR)$(BINDIR)/syszen-helper"
	rm -f "$(DESTDIR)$(BINDIR)/syszen-net-helper"
	rm -f "$(DESTDIR)$(SYSTEMD_SYSTEM_DIR)/syszen-helper.socket"
	rm -f "$(DESTDIR)$(SYSTEMD_SYSTEM_DIR)/syszen-helper.service"
	rm -f "$(DESTDIR)$(SYSTEMD_SYSTEM_DIR)/syszen-net-helper.socket"
	rm -f "$(DESTDIR)$(SYSTEMD_SYSTEM_DIR)/syszen-net-helper.service"
	rm -f "$(DESTDIR)/usr/lib/sysusers.d/syszen-net.conf"
	rm -f "$(DESTDIR)/usr/lib/systemd/user/syszen.service"
	@for spec in $(MEMORY_LOW_DROPINS); do src=$${spec%%:*}; dst="$(DESTDIR)$${spec#*:}"; if [ -e "$$dst" ]; then if cmp -s "$$src" "$$dst"; then rm -f "$$dst"; rmdir "$$(dirname "$$dst")" 2>/dev/null || true; else echo "Preserving foreign drop-in: $$dst"; fi; fi; done
	rm -f "$(DESTDIR)/etc/syszen.conf.example"
	rm -rf "$(DESTDIR)$(PREFIX)/share/licenses/syszen" "$(DESTDIR)$(PREFIX)/share/doc/syszen"
	@if [ -z "$(DESTDIR)" ]; then systemctl daemon-reload && echo "Persistent MemoryLow drop-ins removed; verify runtime MemoryLow after daemon-reload or reboot."; fi
	@if [ -n "$(DESTDIR)" ]; then \
		rm -f "$(DESTDIR)/var/lib/syszen/hw-state" "$(DESTDIR)/var/lib/syszen/net-state"; \
	fi
	rm -f "$(DESTDIR)/var/lib/syszen/hw-state.tmp" "$(DESTDIR)/var/lib/syszen/net-state.tmp"
	@rmdir "$(DESTDIR)/var/lib/syszen" 2>/dev/null || true
	@echo "Removed system binaries, units, hardware/network state (config preserved)."

deploy-my-pc:
	./scripts/deploy-my-pc.sh

clean:
	$(CARGO) clean
