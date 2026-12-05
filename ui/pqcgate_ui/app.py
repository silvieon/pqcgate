"""pqcgate-ui: the PQC Gate desktop app for Linux (GTK 4 + libadwaita).

It edits the same YAML file the gateway reads, checks every save with
`pqcgate check`, asks the gateway to reload, and shows live state from the
gateway's local status endpoint. The system config and the service are
changed through pqcgate-ui-helper with pkexec (one polkit prompt), so the app
itself runs as you.

Styling: libadwaita, light or dark as the desktop says. Extra CSS from
~/.config/pqcgate/ui.css (or --css FILE) is applied on top.
"""

import argparse
import os
import signal
import subprocess
import sys
import threading

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, Gtk  # noqa: E402

from . import config_edit as ce  # noqa: E402
from .client import StatusClient  # noqa: E402
from .widgets import (action_row, ask, clear_group, combo_row, entry_row, esc, icon_button,  # noqa: E402
                      label, spin_row, switch_row, tell)

HERE = os.path.dirname(os.path.abspath(__file__))
APP_ID = "io.github.silvieon.PqcGate"
try:  # the packages write the release version here
    with open(os.path.join(HERE, "VERSION")) as _f:
        VERSION = _f.read().strip()
except OSError:
    VERSION = "dev"

PAGES = (  # name, title, icon
    ("overview", "Overview", "utilities-system-monitor-symbolic"),
    ("switches", "Switches", "emblem-system-symbolic"),
    ("allowlist", "Allowlist", "security-high-symbolic"),
    ("listeners", "Listeners", "network-server-symbolic"),
    ("logging", "Logging", "text-x-generic-symbolic"),
    ("activity", "Activity", "document-open-recent-symbolic"),
)


def in_thread(work, done):
    """Run work() off the main loop; done(result, error) back on it."""
    def run():
        try:
            r, e = work(), None
        except Exception as ex:  # noqa: BLE001
            r, e = None, ex
        GLib.idle_add(lambda: done(r, e) and False)
    threading.Thread(target=run, daemon=True).start()


class Window(Adw.ApplicationWindow):
    def __init__(self, app, opts):
        super().__init__(application=app, title="PQC Gate")
        self.set_default_size(1000, 700)
        self.opts = opts
        self.path = opts.config or ce.find_config()
        self.data = {}
        self.dirty = False
        self.loading = False
        self.locked = False       # the config exists but only root can read it
        self.status = None
        self.service = (None, None, None)
        self.paused = False
        self.child = None         # a gateway started for a per-user config
        self.client = StatusClient(opts.status or "")
        self.pending_confirm = None
        self.last_msg = ""
        self.busy = False

        self.build()
        self.build_actions()
        self.connect("close-request", self.on_close)
        self.show_page(opts.page or "overview")
        self.load_config()
        self.refresh()
        GLib.timeout_add_seconds(max(1, opts.interval), self.tick)
        if opts.selftest:
            from .selftest import SelfTest
            SelfTest(self, opts.selftest, setup=opts.setup).start()
        elif opts.setup or (not os.path.exists(self.path) and not opts.config):
            GLib.idle_add(lambda: self.open_setup() and False)

    # --- layout ------------------------------------------------------------

    def build(self):
        self.toasts = Adw.ToastOverlay()
        self.set_content(self.toasts)
        outer = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL)
        self.toasts.set_child(outer)

        # Sidebar, as in GNOME Settings.
        side = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        side.set_size_request(220, -1)
        shb = Adw.HeaderBar(show_end_title_buttons=False)
        shb.set_title_widget(Adw.WindowTitle(title="PQC Gate"))
        menu = Gio.Menu()
        sec = Gio.Menu()
        sec.append("Setup Assistant…", "win.setup")
        sec.append("Open Config File", "win.open-config")
        menu.append_section(None, sec)
        svc = Gio.Menu()
        svc.append("Start Gateway", "win.start")
        svc.append("Stop Gateway", "win.stop")
        svc.append("Restart Gateway", "win.restart")
        svc.append("Start at Boot", "win.enable")
        menu.append_section(None, svc)
        about = Gio.Menu()
        about.append("Keyboard Shortcuts", "win.show-help-overlay")
        about.append("About PQC Gate", "win.about")
        menu.append_section(None, about)
        mb = Gtk.MenuButton(icon_name="open-menu-symbolic", menu_model=menu, tooltip_text="Main Menu")
        shb.pack_end(mb)
        side.append(shb)
        self.nav = Gtk.ListBox()
        self.nav.add_css_class("navigation-sidebar")
        self.nav.set_selection_mode(Gtk.SelectionMode.BROWSE)
        for name, title, icon in PAGES:
            row = Gtk.ListBoxRow()
            row.page = name
            b = Gtk.Box(spacing=12)
            b.append(Gtk.Image(icon_name=icon))
            b.append(Gtk.Label(label=title, xalign=0))
            row.set_child(b)
            self.nav.append(row)
        self.nav.connect("row-selected", lambda _l, r: r is not None and self.show_page(r.page))
        sc = Gtk.ScrolledWindow(vexpand=True, hscrollbar_policy=Gtk.PolicyType.NEVER)
        sc.set_child(self.nav)
        side.append(sc)
        outer.append(side)
        outer.append(Gtk.Separator(orientation=Gtk.Orientation.VERTICAL))

        # Content.
        main = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, hexpand=True)
        hb = Adw.HeaderBar(show_start_title_buttons=False)
        self.wtitle = Adw.WindowTitle(title="Overview", subtitle=self.path)
        hb.set_title_widget(self.wtitle)
        self.save_btn = Gtk.Button(label="Save and Reload", tooltip_text="Check the config, save it and reload the gateway (Ctrl+S)")
        self.save_btn.add_css_class("suggested-action")
        self.save_btn.set_sensitive(False)
        self.save_btn.connect("clicked", self.on_save)
        hb.pack_end(self.save_btn)
        self.revert_btn = Gtk.Button(label="Revert", tooltip_text="Throw away unsaved changes")
        self.revert_btn.set_sensitive(False)
        self.revert_btn.connect("clicked", lambda *_: self.revert())
        hb.pack_start(self.revert_btn)
        self.conn = label("", css=("badge", "conn-unknown"))
        self.conn.set_valign(Gtk.Align.CENTER)
        hb.pack_start(self.conn)
        main.append(hb)

        self.outer_stack = Gtk.Stack(vexpand=True)
        self.stack = Gtk.Stack(transition_type=Gtk.StackTransitionType.CROSSFADE)
        self.outer_stack.add_named(self.stack, "pages")
        self.build_locked()
        main.append(self.outer_stack)
        outer.append(main)

        self.build_overview()
        self.build_switches()
        self.build_allowlist()
        self.build_listeners()
        self.build_logging()
        self.build_activity()

    def build_actions(self):
        acts = {
            "setup": lambda *_: self.open_setup(),
            "open-config": lambda *_: self.open_config_file(),
            "start": lambda *_: self.service_action("start"),
            "stop": lambda *_: self.service_action("stop"),
            "restart": lambda *_: self.service_action("restart"),
            "about": lambda *_: self.about(),
            "save": lambda *_: self.save_btn.get_sensitive() and self.on_save(),
        }
        self.actions = {}
        for name, fn in acts.items():
            a = Gio.SimpleAction.new(name, None)
            a.connect("activate", fn)
            self.add_action(a)
            self.actions[name] = a
        en = Gio.SimpleAction.new_stateful("enable", None, GLib.Variant.new_boolean(False))
        en.connect("change-state", self.on_enable)
        self.add_action(en)
        self.actions["enable"] = en
        app = self.get_application()
        app.set_accels_for_action("win.save", ["<Control>s"])
        app.set_accels_for_action("win.setup", ["<Control>n"])
        app.set_accels_for_action("app.quit", ["<Control>q"])
        self.set_help_overlay(self.shortcuts())

    @staticmethod
    def shortcuts():
        rows = "".join(
            '<child><object class="GtkShortcutsShortcut"><property name="accelerator">%s</property>'
            '<property name="title">%s</property></object></child>' % (a, t)
            for a, t in (("&lt;Control&gt;s", "Save and reload"), ("&lt;Control&gt;n", "Setup assistant"),
                         ("&lt;Control&gt;question", "Keyboard shortcuts"), ("&lt;Control&gt;q", "Quit")))
        b = Gtk.Builder.new_from_string(
            '<interface><object class="GtkShortcutsWindow" id="w"><property name="modal">1</property>'
            '<child><object class="GtkShortcutsSection"><property name="section-name">main</property>'
            '<child><object class="GtkShortcutsGroup"><property name="title">General</property>%s'
            '</object></child></object></child></object></interface>' % rows, -1)
        return b.get_object("w")

    def show_page(self, name):
        names = [p[0] for p in PAGES]
        if name not in names:
            return
        if self.stack.get_visible_child_name() != name:
            self.stack.set_visible_child_name(name)
        self.wtitle.set_title(dict((p[0], p[1]) for p in PAGES)[name])
        row = self.nav.get_row_at_index(names.index(name))
        if self.nav.get_selected_row() is not row:
            self.nav.select_row(row)

    def page(self, name, title):
        p = Adw.PreferencesPage(title=title)
        p.set_name(name)
        self.stack.add_named(p, name)
        return p

    # --- messages ----------------------------------------------------------

    def say(self, text, kind="info"):
        """A toast. Long texts (check output) get a dialog instead."""
        self.last_msg = text
        if kind == "error" and ("\n" in text or len(text) > 120):
            head, _, body = text.partition("\n")
            tell(self, head.rstrip(":"), body or text)
            return
        t = Adw.Toast(title=esc(text.splitlines()[0] if text else ""))
        t.set_timeout(6 if kind in ("warn", "error") else 3)
        self.toasts.add_toast(t)

    # --- config file -------------------------------------------------------

    def is_system(self):
        return os.path.abspath(self.path) == ce.SYSTEM_CONFIG

    def load_config(self, text=None):
        self.loading = True
        try:
            if text is not None:
                self.data = ce.loads(text)
            else:
                self.data = ce.load(self.path)
            self.locked = False
            if not self.opts.status:
                self.client.addr = str((self.data.get("status") or {}).get("listen", "") or "")
        except FileNotFoundError:
            self.data = {}
            self.locked = False
        except PermissionError:
            self.data = {}
            self.locked = True
        except Exception as e:  # noqa: BLE001
            self.data = {}
            self.say("Can't read %s: %s" % (self.path, e), "error")
        self.wtitle.set_subtitle(self.path)
        self.outer_stack.set_visible_child_name("locked" if self.locked else "pages")
        self.fill_switches()
        self.fill_allowlist()
        self.fill_listeners()
        self.fill_logging()
        self.loading = False
        self.set_dirty(False)

    def set_dirty(self, d=True):
        if self.loading:
            return
        self.dirty = d
        self.save_btn.set_sensitive(d and not self.busy)
        self.revert_btn.set_sensitive(d and not self.busy)

    def on_save(self, *_):
        if self.is_system() and not ce.writable(self.path):
            self.set_busy(True)
            text = ce.dumps(self.data)
            in_thread(lambda: ce.run_job(config_text=text), self.saved_privileged)
            return
        ok, msg = ce.save(self.data, self.path)
        if not ok:
            self.say(msg, "error")
            return
        self.after_save(msg)
        self.load_config()

    def saved_privileged(self, _res, err):
        self.set_busy(False)
        if err:
            self.say(str(err) if "\n" in str(err) else "Not saved: %s" % err, "error")
            return
        self.after_save("Saved " + self.path)

    def after_save(self, msg):
        self.set_dirty(False)
        if self.client.addr:
            rok, rmsg = self.safe(self.client.reload)
            self.say("Saved. The gateway reloaded its config." if rok else
                     "%s. Reload: %s (the gateway also re-reads the file within 15 s)" % (msg, rmsg), "ok" if rok else "warn")
        else:
            self.say("Saved. The gateway picks the change up within 15 s.", "ok")
        self.refresh()

    def set_busy(self, b):
        self.busy = b
        self.save_btn.set_sensitive(self.dirty and not b)
        self.revert_btn.set_sensitive(self.dirty and not b)

    @staticmethod
    def safe(fn):
        try:
            return fn()
        except Exception as e:  # noqa: BLE001
            return False, str(e)

    # --- locked system config ------------------------------------------------

    def build_locked(self):
        sp = Adw.StatusPage(icon_name="system-lock-screen-symbolic", title="Settings Are Locked")
        sp.set_description("Only administrators can read the gateway's config. Unlock to view and change it.")
        b = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, halign=Gtk.Align.CENTER)
        un = Gtk.Button(label="_Unlock…", use_underline=True)
        un.add_css_class("pill")
        un.add_css_class("suggested-action")
        un.connect("clicked", lambda *_: self.unlock())
        b.append(un)
        sp.set_child(b)
        self.outer_stack.add_named(sp, "locked")

    def unlock(self):
        in_thread(ce.read_privileged, self.unlocked)

    def unlocked(self, text, err):
        if err:
            self.say("Not unlocked: %s" % err, "warn")
            return
        self.load_config(text=text)
        self.say("Unlocked " + self.path)

    def revert(self):
        if self.is_system() and os.path.exists(self.path) and not os.access(self.path, os.R_OK):
            self.unlock()  # polkit remembers the last authorization for a few minutes
        else:
            self.load_config()

    # --- live status -------------------------------------------------------

    def tick(self):
        if not self.paused:
            self.refresh()
        return True

    def refresh(self):
        system = self.is_system()

        def work():
            svc = ce.service_state() if system else (None, None, None)
            try:
                return self.client.status(), self.client.recent(200), None, svc
            except Exception as e:  # noqa: BLE001
                return None, None, str(e), svc
        in_thread(work, lambda r, _e: r and self.apply_status(*r))

    def apply_status(self, st, rec, err, svc):
        self.service = svc
        for c in ("conn-ok", "conn-down", "conn-unknown"):
            self.conn.remove_css_class(c)
        if err:
            self.status = None
            self.conn.set_text("Not running" if self.client.addr else "No status")
            self.conn.add_css_class("conn-down")
            self.conn.set_tooltip_text(err)
        else:
            self.status = st
            self.conn.set_text("Running")
            self.conn.add_css_class("conn-ok")
            self.conn.set_tooltip_text("gateway %s at %s" % (st.get("version", "?"), self.client.addr))
        self.fill_overview()
        self.fill_effective()
        self.fill_log_stats()
        self.fill_activity(rec or [])
        self.sync_actions()

    def sync_actions(self):
        installed, active, enabled = self.service
        system = self.is_system()
        running = self.status is not None or active == "active"
        if system:
            self.actions["start"].set_enabled(bool(installed) and not running)
            self.actions["stop"].set_enabled(bool(installed) and running)
            self.actions["restart"].set_enabled(bool(installed))
            self.actions["enable"].set_enabled(bool(installed))
            self.actions["enable"].set_state(GLib.Variant.new_boolean(bool(enabled)))
        else:
            mine = self.child is not None and self.child.poll() is None
            self.actions["start"].set_enabled(not running and os.path.exists(self.path))
            self.actions["stop"].set_enabled(mine)
            self.actions["restart"].set_enabled(mine)
            self.actions["enable"].set_enabled(False)

    # --- service -----------------------------------------------------------

    def service_action(self, step):
        if not self.is_system():
            return self.user_gateway(step)
        self.say({"start": "Starting", "stop": "Stopping", "restart": "Restarting"}.get(step, step) + " the gateway…")
        in_thread(lambda: ce.run_job(service=[step]), lambda _r, e: (
            self.say("Gateway: %s failed: %s" % (step, e), "error") if e else self.say("Gateway: %s done" % step, "ok"),
            self.refresh()))

    def on_enable(self, action, value):
        step = "enable" if value.get_boolean() else "disable"
        in_thread(lambda: ce.run_job(service=[step]), lambda _r, e: (
            self.say("Start at boot: %s" % e, "error") if e else (
                action.set_state(value), self.say("The gateway starts at boot" if step == "enable" else "The gateway no longer starts at boot", "ok")),
            self.refresh()))

    def user_gateway(self, step):
        """A per-user config has no service: the app runs the gateway itself,
        until you stop it or close the app."""
        if step in ("stop", "restart") and self.child is not None:
            self.child.send_signal(signal.SIGTERM)
            try:
                self.child.wait(5)
            except subprocess.TimeoutExpired:
                self.child.kill()
            self.child = None
            if step == "stop":
                self.say("Gateway stopped")
        if step in ("start", "restart"):
            exe = ce.find_pqcgate()
            if not exe:
                self.say("pqcgate is not installed", "error")
                return
            log = os.path.join(GLib.get_user_state_dir(), "pqcgate")
            os.makedirs(log, exist_ok=True)
            out = open(os.path.join(log, "gateway.out"), "ab")
            self.child = subprocess.Popen([exe, "run", "-c", self.path], stdout=out, stderr=subprocess.STDOUT,
                                          start_new_session=True)
            out.close()
            self.say("Gateway started; it runs until you stop it or close PQC Gate")
        GLib.timeout_add(800, lambda: self.refresh() and False)

    def on_close(self, *_):
        if self.child is not None and self.child.poll() is None:
            self.child.terminate()
        return False

    # --- overview ----------------------------------------------------------

    def build_overview(self):
        p = self.page("overview", "Overview")
        g = Adw.PreferencesGroup(title="Gateway")
        self.ov_rows = {}
        for key, title in (("state", "State"), ("service", "Service"), ("version", "Version"), ("config", "Config"),
                           ("started", "Started"), ("clock", "Clock"), ("log", "Log")):
            r = action_row(title)
            r.set_subtitle_selectable(True) if hasattr(r, "set_subtitle_selectable") else None
            g.add(r)
            self.ov_rows[key] = r
        self.ov_start = Gtk.Button(label="Start", valign=Gtk.Align.CENTER)
        self.ov_start.add_css_class("suggested-action")
        self.ov_start.connect("clicked", lambda *_: self.service_action("start"))
        self.ov_rows["state"].add_suffix(self.ov_start)
        self.ov_status_on = Gtk.Button(label="Turn On", valign=Gtk.Align.CENTER,
                                       tooltip_text="Set status.listen to 127.0.0.1:8787, so this app can see the gateway")
        self.ov_status_on.connect("clicked", lambda *_: self.turn_on_status())
        self.ov_rows["state"].add_suffix(self.ov_status_on)
        p.add(g)

        g = Adw.PreferencesGroup(title="Sessions Since Start",
                                 description="Counted even when the log is off.")
        self.tiles = {}
        box = Gtk.Box(spacing=12, homogeneous=True)
        for v in ("pass", "allowlisted", "violation", "reject"):
            t = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            t.add_css_class("card")
            t.add_css_class("tile")
            n = label("–", css=("tile-num", "verdict-" + v), xalign=0.5)
            t.append(n)
            t.append(label(v, css=("tile-label", "dim-label"), xalign=0.5))
            box.append(t)
            self.tiles[v] = n
        g.add(box)
        p.add(g)

        self.ov_listen = Adw.PreferencesGroup(title="Listeners")
        self.ov_listen_rows = []
        self.ov_listen_sig = None
        p.add(self.ov_listen)

    def turn_on_status(self):
        ce.set_status_listen(self.data, "127.0.0.1:8787")
        self.client.addr = "127.0.0.1:8787"
        self.set_dirty()
        self.say("Status endpoint set to 127.0.0.1:8787. Save, then restart the gateway.")

    def fill_overview(self):
        st = self.status or {}
        installed, active, enabled = self.service
        r = self.ov_rows
        if self.status:
            r["state"].set_subtitle("Running")
        elif not self.client.addr:
            r["state"].set_subtitle(esc("Unknown: the status endpoint is off (status.listen in the config)"))
        else:
            r["state"].set_subtitle(esc("Not reachable at %s" % self.client.addr))
        running = self.status is not None or active == "active"
        self.ov_start.set_visible(not running and (installed or not self.is_system()) and os.path.exists(self.path) and not self.locked)
        self.ov_status_on.set_visible(not self.client.addr and not self.locked and bool(self.data or os.path.exists(self.path)))
        if self.is_system():
            if installed is None:
                svc = "Unknown"
            elif not installed:
                svc = "Not installed (install the pqcgate package)"
            else:
                svc = "%s, %s at boot" % ({"active": "Running", "inactive": "Stopped", "failed": "Failed",
                                           "activating": "Starting", "deactivating": "Stopping"}.get(active, active or "?"),
                                          "starts" if enabled else "doesn't start")
        else:
            svc = "None: a per-user config. Start runs the gateway while PQC Gate is open."
        r["service"].set_subtitle(esc(svc))
        r["version"].set_subtitle(esc(st.get("version", "–")))
        r["config"].set_subtitle(esc(st.get("config") or self.path))
        r["started"].set_subtitle(esc(st.get("started", "–")))
        r["clock"].set_subtitle(esc("%s (%s)" % (st.get("now", ""), st.get("timezone", ""))) if st else "–")
        r["log"].set_subtitle(esc(self.log_summary(st.get("log") or {})) if st else "–")

        totals = {}
        for k, n in ((st.get("counters") or {}).get("decisions") or {}).items():
            v = k.rsplit("/", 1)[-1]
            totals[v] = totals.get(v, 0) + n
        for v, lb in self.tiles.items():
            lb.set_text(str(totals.get(v, 0)) if st else "–")

        ls = st.get("listeners") or []
        sig = tuple((x.get("name"), x.get("protocol"), x.get("bound"), x.get("switch"), x.get("backend")) for x in ls)
        if sig != self.ov_listen_sig:
            self.ov_listen_sig = sig
            clear_group(self.ov_listen, self.ov_listen_rows)
            for name, proto, bound, sw, backend in sig:
                row = action_row(name or "?", "%s · %s → %s" % (proto, bound or "-", backend or "MX"))
                row.add_suffix(label(sw or "", css=("dim-label",)))
                self.ov_listen.add(row)
                self.ov_listen_rows.append(row)
            if not sig:
                row = action_row("No live listeners" if st else "The gateway isn't reachable")
                self.ov_listen.add(row)
                self.ov_listen_rows.append(row)

    @staticmethod
    def log_summary(lg):
        if not lg.get("enabled", True):
            return "off (nothing written)"
        s = "%s, level %s" % (lg.get("reduction", "none"), lg.get("level", "info"))
        if lg.get("batch_interval") not in (None, "0s"):
            s += ", batching %s every %s" % ("/".join(lg.get("batch_verdicts") or []), lg["batch_interval"])
        if lg.get("rate_per_second"):
            s += ", max %s/s" % lg["rate_per_second"]
        if lg.get("sample"):
            s += ", sampling " + ", ".join("%s 1/%s" % kv for kv in lg["sample"].items())
        return s

    # --- switches ----------------------------------------------------------

    def build_switches(self):
        p = self.page("switches", "Switches")
        g = Adw.PreferencesGroup(
            title="Switches",
            description="Off: not checked. Report: allowed and logged. Enforce: sessions not on a post-quantum "
                        "channel are refused. The global switch can only raise the others, never lower them.")
        self.mode_rows = {}
        for name in ("global",) + ce.SWITCHES:
            r = combo_row("Global (cover everything)" if name == "global" else name, ce.MODES)
            r.connect("notify::selected", self.on_mode, name)
            g.add(r)
            self.mode_rows[name] = r
        p.add(g)

    def fill_switches(self):
        for name, r in self.mode_rows.items():
            m = ce.get_mode(self.data, name)
            r.set_selected(ce.MODES.index(m) if m in ce.MODES else 0)
        self.fill_effective()

    def fill_effective(self):
        eff = {s["name"]: s for s in (self.status or {}).get("switches", [])}
        for name, r in self.mode_rows.items():
            s = eff.get(name)
            bits = []
            if s:
                bits.append("In effect now: " + s["effective"] + (", raised by global" if s.get("from_global") else ""))
            if ce.has_schedule(self.data, name):
                bits.append("follows a schedule")
            r.set_subtitle(esc("; ".join(bits)))

    def on_mode(self, r, _pspec, name):
        if self.loading:
            return
        mode = ce.MODES[r.get_selected()]
        if name == "global" and mode != "off" and ce.get_mode(self.data, "global") != mode:
            def answer(ok):
                self.pending_confirm = None
                if ok:
                    self.apply_mode(name, mode)
                else:
                    self.loading = True
                    self.fill_switches()
                    self.loading = False
            self.pending_confirm = ask(
                self, "Turn the global switch to %s?" % mode,
                "This raises every protocol switch to at least %s. In enforce, every SMTP, IMAP, POP3, XMPP, LDAP, "
                "TLS, DNSSEC and Kerberos session that isn't post-quantum is refused, which today is most of them. "
                "Report mode first shows what enforce would break." % mode, "_Change", answer)
            return
        self.apply_mode(name, mode)

    def apply_mode(self, name, mode):
        ce.set_mode(self.data, name, mode)
        self.set_dirty()

    # --- allowlist ---------------------------------------------------------

    def build_allowlist(self):
        p = self.page("allowlist", "Allowlist")
        self.allow = {}
        for kind, title, desc, hint in (
                ("domains", "Domains", "Peers exempt everywhere (still logged as allowlisted). "
                 "Exact names, .suffix or *.wildcard. Entries with an expiry or note are edited in the file.",
                 "partner.example or .bank.example"),
                ("cidrs", "Networks", "Addresses exempt everywhere.", "192.0.2.0/24 or 2001:db8::/32")):
            g = Adw.PreferencesGroup(title=title, description=desc)
            add_row, e = entry_row("Add " + ("a domain" if kind == "domains" else "a network"), hint=hint)
            add = Gtk.Button(icon_name="list-add-symbolic", valign=Gtk.Align.CENTER, tooltip_text="Add")
            add.add_css_class("flat")
            add.connect("clicked", lambda _b, k=kind, en=e: self.on_allow_add(None, k, en))
            add_row.add_suffix(add)
            e.connect("activate" if isinstance(e, Gtk.Entry) else "entry-activated",
                      lambda en, k=kind: self.on_allow_add(None, k, en))
            g.add(add_row)
            p.add(g)
            self.allow[kind] = (g, [], e)

    def fill_allowlist(self):
        for kind, (g, rows, _e) in self.allow.items():
            clear_group(g, rows)
            for i, s in enumerate(ce.allowlist(self.data, kind)):
                r = action_row(s)
                r.add_css_class("monospace-title")
                r.add_suffix(icon_button("user-trash-symbolic", "Remove", self.on_allow_rm, kind, i))
                g.add(r)
                rows.append(r)

    def on_allow_add(self, _b, kind, entry):
        try:
            ce.allowlist_add(self.data, kind, entry.get_text())
        except ValueError as e:
            self.say(str(e).capitalize(), "warn")
            return
        entry.set_text("")
        self.fill_allowlist()
        self.set_dirty()

    def on_allow_rm(self, kind, i):
        ce.allowlist_remove(self.data, kind, i)
        self.fill_allowlist()
        self.set_dirty()

    # --- listeners ---------------------------------------------------------

    def build_listeners(self):
        p = self.page("listeners", "Listeners")
        self.lst_group = Adw.PreferencesGroup(
            title="Listeners", description="Each listener takes connections on one address and passes them on to "
                                           "the real server, if the session is post-quantum (or the switch allows it).")
        add = Gtk.Button(valign=Gtk.Align.CENTER, tooltip_text="Add a listener")
        add.set_child(Adw.ButtonContent(icon_name="list-add-symbolic", label="Add…"))
        add.add_css_class("flat")
        add.connect("clicked", lambda *_: self.edit_listener(None))
        self.lst_group.set_header_suffix(add)
        self.lst_rows = []
        p.add(self.lst_group)

    def fill_listeners(self):
        clear_group(self.lst_group, self.lst_rows)
        ls = ce.listeners(self.data)
        for i, lst in enumerate(ls):
            dest = lst["backend"] or "MX of each recipient"
            r = action_row(lst["name"] or "(no name)", "%s · %s → %s" % (lst["protocol"], lst["listen"], dest), activatable=True)
            r.connect("activated", lambda _r, i=i: self.edit_listener(i))
            r.add_suffix(icon_button("document-edit-symbolic", "Edit", self.edit_listener, i))
            r.add_suffix(icon_button("user-trash-symbolic", "Remove", self.remove_listener, i))
            self.lst_group.add(r)
            self.lst_rows.append(r)
        if not ls:
            r = action_row("No listeners yet", "Add one, or run the setup assistant from the main menu.")
            self.lst_group.add(r)
            self.lst_rows.append(r)

    def edit_listener(self, i):
        from .dialogs import ListenerDialog
        cur = ce.listeners(self.data)[i] if i is not None else None
        self.listener_dialog = ListenerDialog(self, cur, lambda lst: self.listener_done(i, lst))
        self.listener_dialog.present()

    def listener_done(self, i, lst):
        if i is None:
            ce.add_listener(self.data, lst)
        else:
            ce.update_listener(self.data, i, lst)
        self.fill_listeners()
        self.set_dirty()

    def remove_listener(self, i):
        name = ce.listeners(self.data)[i]["name"]

        def answer(ok):
            self.pending_confirm = None
            if ok:
                ce.remove_listener(self.data, i)
                self.fill_listeners()
                self.set_dirty()
        self.pending_confirm = ask(self, "Remove listener %s?" % name,
                                   "The gateway stops listening on its address after you save.", "_Remove", answer)

    # --- logging -----------------------------------------------------------

    def build_logging(self):
        p = self.page("logging", "Logging")
        g = Adw.PreferencesGroup(
            title="Event Log", description="Every session is a decision, so the log grows fast. Batching folds routine "
            "verdicts into one summary line per switch, verdict, group and reason each interval. Refusals and "
            "violations stay individual unless you choose otherwise.")
        r, self.lg_enabled = switch_row("Write the log", "Off writes nothing at all; the counters and this app keep working")
        self.lg_enabled.connect("notify::active", self.on_log)
        g.add(r)
        self.lg_preset = combo_row("Preset", ce.PRESETS,
                                   "none: every event. balanced: batch passes each minute, max 500/s. quiet: warnings up, batch 5 min, max 100/s.")
        self.lg_preset.connect("notify::selected", self.on_log)
        g.add(self.lg_preset)
        self.lg_level = combo_row("Minimum level", ("(preset)",) + ce.LEVELS,
                                  "info: everything. warn: refusals, violations, handshake failures. error: backend and config errors.")
        self.lg_level.connect("notify::selected", self.on_log)
        g.add(self.lg_level)
        p.add(g)

        g = Adw.PreferencesGroup(title="Overrides", description="Leave these off to use the preset's values.")
        self.lg_batch_x = Adw.ExpanderRow(title="Batching", subtitle="Which decisions go into summaries, and how often")
        self.lg_batch_x.set_show_enable_switch(True)
        self.lg_batch_x.connect("notify::enable-expansion", self.on_log)
        r, self.lg_batch = spin_row("Interval", 0, 86400, 5, "Seconds; 0 turns batching off")
        self.lg_batch.connect("value-changed", self.on_log)
        self.lg_batch_x.add_row(r)
        self.lg_verdicts = {}
        for v in ce.VERDICTS:
            r = action_row("Batch " + v, activatable=True)
            cb = Gtk.CheckButton(valign=Gtk.Align.CENTER)
            cb.connect("toggled", self.on_log)
            r.add_prefix(cb)
            r.set_activatable_widget(cb)
            self.lg_batch_x.add_row(r)
            self.lg_verdicts[v] = cb
        g.add(self.lg_batch_x)
        self.lg_rate_x = Adw.ExpanderRow(title="Rate limit", subtitle="Drops are counted and reported in a log_dropped line")
        self.lg_rate_x.set_show_enable_switch(True)
        self.lg_rate_x.connect("notify::enable-expansion", self.on_log)
        r, self.lg_rate = spin_row("Lines per second", 0, 1000000, 10, "0 = unlimited")
        self.lg_rate.connect("value-changed", self.on_log)
        self.lg_rate_x.add_row(r)
        r, self.lg_burst = spin_row("Burst", 0, 1000000, 10)
        self.lg_burst.connect("value-changed", self.on_log)
        self.lg_rate_x.add_row(r)
        g.add(self.lg_rate_x)
        p.add(g)

        g = Adw.PreferencesGroup(title="Sampling", description="Keep 1 in N individual lines (1 keeps all). Applies to verdicts that aren't batched.")
        self.lg_sample = {}
        for v in ("pass", "violation"):
            r, s = spin_row("Keep 1 in N " + ("passes" if v == "pass" else "violations"), 1, 100000, 1)
            s.connect("value-changed", self.on_log)
            g.add(r)
            self.lg_sample[v] = s
        p.add(g)

        g = Adw.PreferencesGroup(title="Since Start")
        self.lg_stats = {}
        for key, title in (("seen", "Events seen"), ("written", "Written"), ("batched", "Batched"),
                           ("summaries_written", "Summary lines"), ("sampled_out", "Sampled out"),
                           ("rate_dropped", "Dropped by the rate limit"), ("filtered_by_level", "Below the level"),
                           ("not_written_log_off", "Not written (log off)")):
            r = action_row(title)
            n = label("–", css=("numeric",))
            r.add_suffix(n)
            g.add(r)
            self.lg_stats[key] = n
        p.add(g)

    def fill_logging(self):
        s = ce.log_settings(self.data)
        self.lg_enabled.set_active(s["enabled"])
        self.lg_preset.set_selected(ce.PRESETS.index(s["reduction"]) if s["reduction"] in ce.PRESETS else 0)
        self.lg_level.set_selected((ce.LEVELS.index(s["level"]) + 1) if s["level"] in ce.LEVELS else 0)
        self.lg_batch_x.set_enable_expansion(s["batch_interval"] is not None)
        self.lg_batch.set_value(s["batch_interval"] or 0)
        for v, cb in self.lg_verdicts.items():
            cb.set_active(v in s["batch_verdicts"])
        for v, sp in self.lg_sample.items():
            sp.set_value(s["sample"].get(v, 1))
        self.lg_rate_x.set_enable_expansion(s["rate_per_second"] is not None)
        self.lg_rate.set_value(float(s["rate_per_second"] or 0))
        self.lg_burst.set_value(float(s["burst"] or 0))
        self.sync_log_sensitivity()

    def sync_log_sensitivity(self):
        on = self.lg_enabled.get_active()
        for w in (self.lg_preset, self.lg_level, self.lg_batch_x, self.lg_rate_x, *self.lg_sample.values()):
            w.set_sensitive(on)

    def on_log(self, *_):
        self.sync_log_sensitivity()
        if self.loading:
            return
        lvl = self.lg_level.get_selected()
        batch = self.lg_batch_x.get_enable_expansion()
        rate = self.lg_rate_x.get_enable_expansion()
        try:
            ce.set_log(
                self.data,
                enabled=self.lg_enabled.get_active(),
                reduction=ce.PRESETS[self.lg_preset.get_selected()],
                level="" if lvl == 0 else ce.LEVELS[lvl - 1],
                batch_interval=int(self.lg_batch.get_value()) if batch else -1,
                batch_verdicts=[v for v, cb in self.lg_verdicts.items() if cb.get_active()] if batch else None,
                sample={v: int(sp.get_value()) for v, sp in self.lg_sample.items()},
                rate_per_second=self.lg_rate.get_value() if rate else -1,
                burst=int(self.lg_burst.get_value()),
            )
        except ValueError as e:
            self.say(str(e), "warn")
            return
        self.set_dirty()

    def fill_log_stats(self):
        c = (self.status or {}).get("counters")
        for key, lb in self.lg_stats.items():
            if not c:
                lb.set_text("–")
            elif key == "seen":
                lb.set_text(str(sum((c.get("events") or {}).values())))
            else:
                lb.set_text(str(c.get(key, 0)))

    # --- activity ----------------------------------------------------------

    def build_activity(self):
        p = self.page("activity", "Activity")
        self.act_group = Adw.PreferencesGroup(title="Recent Decisions",
                                              description="Newest first, kept in the gateway's memory (log.recent).")
        bar = Gtk.Box(spacing=6, valign=Gtk.Align.CENTER)
        self.act_filter = Gtk.DropDown.new_from_strings(["All verdicts"] + list(ce.VERDICTS))
        self.act_filter.connect("notify::selected", lambda *_: self.refresh())
        bar.append(self.act_filter)
        pause = Gtk.ToggleButton(icon_name="media-playback-pause-symbolic", tooltip_text="Pause")
        pause.connect("toggled", lambda b: setattr(self, "paused", b.get_active()))
        bar.append(pause)
        self.act_group.set_header_suffix(bar)
        self.act_rows = []
        self.act_sig = None
        p.add(self.act_group)

    def fill_activity(self, rec):
        sel = self.act_filter.get_selected()
        want = None if sel == 0 else ce.VERDICTS[sel - 1]
        shown = [d for d in rec if not want or d.get("verdict") == want][:200]
        sig = (want, bool(self.status), tuple((d.get("ts"), d.get("client"), d.get("verdict")) for d in shown[:5]), len(shown))
        if sig == self.act_sig:
            return
        self.act_sig = sig
        clear_group(self.act_group, self.act_rows)
        for d in shown:
            v = str(d.get("verdict", ""))
            title = "%s  %s" % (d.get("client", ""), d.get("group") or d.get("tls") or "")
            r = action_row(title, str(d.get("reason", "")))
            if hasattr(r, "set_subtitle_lines"):
                r.set_subtitle_lines(1)
            r.set_tooltip_text(str(d.get("reason", "")))
            badge = label(v, css=("badge", "verdict-" + v), xalign=0.5)
            badge.set_valign(Gtk.Align.CENTER)
            badge.set_width_chars(11)
            r.add_prefix(badge)
            r.add_suffix(label("%s  %s" % (d.get("switch", ""), str(d.get("ts", ""))[11:19]), css=("dim-label", "numeric")))
            self.act_group.add(r)
            self.act_rows.append(r)
        if not shown:
            r = action_row("No decisions yet" if self.status else "The gateway isn't reachable")
            self.act_group.add(r)
            self.act_rows.append(r)

    # --- menu items --------------------------------------------------------

    def open_setup(self):
        from .dialogs import SetupDialog
        self.setup_dialog = SetupDialog(self)
        self.setup_dialog.present()
        return self.setup_dialog

    def setup_done(self, path, start_user_gateway=False):
        """The assistant wrote a config: switch to it."""
        self.path = path
        self.client.addr = self.opts.status or ""
        self.status = None
        self.load_config()
        self.refresh()
        self.show_page("overview")
        if start_user_gateway:
            self.user_gateway("start")

    def open_config_file(self):
        f = Gio.File.new_for_path(self.path)
        try:
            Gio.AppInfo.launch_default_for_uri(f.get_uri(), None)
        except GLib.Error as e:
            self.say("Can't open %s: %s" % (self.path, e.message), "error")

    def about(self):
        if hasattr(Adw, "AboutWindow"):
            w = Adw.AboutWindow(transient_for=self, application_name="PQC Gate", application_icon=APP_ID,
                                version=VERSION, developer_name="silvieon", license_type=Gtk.License.APACHE_2_0,
                                website="https://github.com/silvieon/pqcgate",
                                issue_url="https://github.com/silvieon/pqcgate/issues",
                                comments="Refuses sessions that aren't on a post-quantum (hybrid ML-KEM) channel.")
        else:
            w = Gtk.AboutDialog(transient_for=self, modal=True, program_name="PQC Gate", logo_icon_name=APP_ID,
                                version=VERSION, license_type=Gtk.License.APACHE_2_0,
                                website="https://github.com/silvieon/pqcgate",
                                comments="Refuses sessions that aren't on a post-quantum (hybrid ML-KEM) channel.")
        w.present()


def load_css(extra):
    disp = Gdk.Display.get_default()
    if disp is None:
        return
    files = [(os.path.join(HERE, "style.css"), Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)]
    user = ce.user_css_path()
    if os.path.isfile(user):
        files.append((user, Gtk.STYLE_PROVIDER_PRIORITY_USER))
    if extra:
        files.append((extra, Gtk.STYLE_PROVIDER_PRIORITY_USER + 1))
    for f, prio in files:
        prov = Gtk.CssProvider()
        try:
            prov.load_from_path(f)
        except GLib.Error as e:  # pragma: no cover
            print("css %s: %s" % (f, e), file=sys.stderr)
            continue
        Gtk.StyleContext.add_provider_for_display(disp, prov, prio)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pqcgate-ui", description=__doc__.splitlines()[0])
    ap.add_argument("-c", "--config", help="config file (default: the same search as pqcgate: $PQCGATE_CONFIG, "
                                           "~/.config/pqcgate, /etc/xdg, /etc/pqcgate)")
    ap.add_argument("--status", help="status endpoint, e.g. 127.0.0.1:8787 or unix:/run/pqcgate/status.sock "
                                     "(default: status.listen from the config)")
    ap.add_argument("--css", help="extra stylesheet applied on top of the app's and ~/.config/pqcgate/ui.css")
    ap.add_argument("--interval", type=int, default=2, help="refresh seconds")
    ap.add_argument("--page", choices=[p[0] for p in PAGES])
    ap.add_argument("--setup", action="store_true", help="open the setup assistant")
    ap.add_argument("--version", action="version", version="pqcgate-ui " + VERSION)
    ap.add_argument("--selftest", metavar="DIR", help=argparse.SUPPRESS)  # scripted UI test, screenshots into DIR
    opts = ap.parse_args(argv)
    # One window per user, as GNOME apps do; -c and the self-test get their own.
    flags = Gio.ApplicationFlags.NON_UNIQUE if (opts.config or opts.selftest) else Gio.ApplicationFlags.FLAGS_NONE
    app = Adw.Application(application_id=APP_ID, flags=flags)
    GLib.set_application_name("PQC Gate")

    q = Gio.SimpleAction.new("quit", None)
    q.connect("activate", lambda *_: [w.close() for w in app.get_windows()])
    app.add_action(q)

    def activate(a):
        w = a.get_active_window()
        if w is None:
            load_css(opts.css)
            w = Window(a, opts)
        w.present()

    app.connect("activate", activate)
    rc = app.run([sys.argv[0]])
    if opts.selftest:
        from . import selftest
        return 1 if selftest.EXIT is None else selftest.EXIT
    return rc
