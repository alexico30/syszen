const Applet = imports.ui.applet;
const GLib = imports.gi.GLib;
const Mainloop = imports.mainloop;
const Util = imports.misc.util;

function SyszenApplet(metadata, orientation, panelHeight, instanceId) {
    this._init(metadata, orientation, panelHeight, instanceId);
}

SyszenApplet.prototype = {
    __proto__: Applet.TextIconApplet.prototype,

    _init: function(metadata, orientation, panelHeight, instanceId) {
        Applet.TextIconApplet.prototype._init.call(this, orientation, panelHeight, instanceId);
        this.set_applet_icon_symbolic_name("utilities-system-monitor-symbolic");
        this.set_applet_label("zen");
        this.set_applet_tooltip("syszen: initializing telemetry...");
        this._runtimeDir = GLib.get_user_runtime_dir();
        this._timerId = Mainloop.timeout_add_seconds(1, () => this._refresh());
        this._refresh();
    },

    _readJson: function(filename) {
        try {
            let path = GLib.build_filenamev([this._runtimeDir, filename]);
            let [ok, contents] = GLib.file_get_contents(path);
            if (!ok) return null;
            return JSON.parse(imports.byteArray.toString(contents));
        } catch (e) {
            return null;
        }
    },

    _refresh: function() {
        let state = this._readJson("syszen-state.json");
        let tel = this._readJson("syszen-telemetry.json");
        let st = this._readJson("syszen-stutter.json");
        if (!state) {
            this.set_applet_label("zen off");
            this.set_applet_tooltip("syszen daemon is not running");
            return true;
        }
        let mode = state.mode || "desktop";
        let phase = (tel && tel.phase) ? tel.phase : mode;
        let cpuset = (tel && tel.bg_cpuset && tel.bg_cpuset !== "auto") ? ("\nBG cpuset: " + tel.bg_cpuset) : "";
        let tag = mode.startsWith("gaming") ? "GAME" : mode === "build" ? "BUILD" : "ZEN";
        let risk = tel ? (tel.risk || 0) : 0;
        let dom = tel ? (tel.dominant || "clean") : "clean";
        let stall = st ? (st.stall_ms || 0).toFixed(1) : "0.0";
        let fpsTxt = (tel && tel.frame_source === "mangohud")
            ? ("\nMangoHud: " + (tel.fps_avg || 0).toFixed(0) + " FPS (1% " + (tel.fps_1pct_low || 0).toFixed(0) + ")")
            : "";
        this.set_applet_label(tag + " r:" + risk);
        this.set_applet_tooltip(
            "syszen [" + mode + " / " + phase + "]\n" +
            "Responsiveness Risk: " + risk + "/100 (" + dom + ")\n" +
            "Stutter DNA Peak: " + stall + " ms" + cpuset + fpsTxt + "\n" +
            "Click to launch syszen Cockpit"
        );
        return true;
    },

    on_applet_clicked: function() {
        Util.spawnCommandLine(
            "sh -c 'PATH=\"$HOME/.local/bin:$PATH\"; " +
            "if command -v gnome-terminal >/dev/null 2>&1; then exec gnome-terminal -- syszen ui; fi; " +
            "if command -v xfce4-terminal >/dev/null 2>&1; then exec xfce4-terminal -e \"syszen ui\"; fi; " +
            "for t in ghostty konsole alacritty kitty x-terminal-emulator xterm; do " +
            "command -v \"$t\" >/dev/null 2>&1 && exec \"$t\" -e syszen ui; done'"
        );
    },

    on_applet_removed_from_panel: function() {
        if (this._timerId) {
            Mainloop.source_remove(this._timerId);
            this._timerId = 0;
        }
    }
};

function main(metadata, orientation, panelHeight, instanceId) {
    return new SyszenApplet(metadata, orientation, panelHeight, instanceId);
}
