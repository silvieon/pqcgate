"""pqcgate-gtk: a small GTK 4 control panel for pqcgate.

It edits the same YAML file the gateway reads (switches, allowlist, log
reduction), validates it with `pqcgate check`, asks the gateway to reload,
and shows live state from the gateway's local status endpoint.

Styling is plain GTK CSS: the bundled style.css, then ~/.config/pqcgate/ui.css
(or --css FILE) on top, so any rule can be overridden.
"""

import argparse
import os
import sys
import threading

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
from gi.repository import Gdk, Gio, GLib, Gtk  # noqa: E402

from . import config_edit as ce  # noqa: E402
from .client import StatusClient  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
APP_ID = "io.pqcgate.Panel"


def label(text="", css=(), xalign=0.0, wrap=False, selectable=False):
    lb = Gtk.Label(label=text, xalign=xalign)
    lb.set_wrap(wrap)
    lb.set_selectable(selectable)
    for c in css:
        lb.add_css_class(c)
    return lb


def box(vertical=True, spacing=6, css=()):
    b = Gtk.Box(orientation=Gtk.Orientation.VERTICAL if vertical else Gtk.Orientation.HORIZONTAL, spacing=spacing)
    for c in css:
        b.add_css_class(c)
    return b


def clear(container):
    child = container.get_first_child()
    while child is not None:
        nxt = child.get_next_sibling()
        container.remove(child)
        child = nxt


def page(title, subtitle=""):
    outer = box(spacing=12, css=("page",))
    outer.append(label(title, css=("page-title",)))
    if subtitle:
        outer.append(label(subtitle, css=("dim",), wrap=True))
    sc = Gtk.ScrolledWindow()
    sc.set_vexpand(True)
    sc.set_child(outer)
    return sc, outer


class Panel(Gtk.ApplicationWindow):
    def __init__(self, app, opts):
        super().__init__(application=app, title="pqcgate")
        self.set_default_size(980, 680)
        self.opts = opts
        self.path = opts.config or ce.find_config()
        self.data = {}
        self.dirty = False
        self.loading = False
        self.status = None
        self.paused = False
        self.client = StatusClient(opts.status or "")
        self.mode_drops = {}
        self.eff_labels = {}

        hb = Gtk.HeaderBar()
        self.conn = label("connecting", css=("pill", "conn-unknown"))
        hb.pack_start(self.conn)
        self.save_btn = Gtk.Button(label="Save and reload")
        self.save_btn.add_css_class("suggested-action")
        self.save_btn.set_sensitive(False)
        self.save_btn.connect("clicked", self.on_save)
        hb.pack_end(self.save_btn)
        revert = Gtk.Button(label="Revert")
        revert.connect("clicked", lambda *_: self.load_config())
        hb.pack_end(revert)
        self.set_titlebar(hb)

        self.stack = Gtk.Stack()
        self.stack.set_transition_type(Gtk.StackTransitionType.CROSSFADE)
        side = Gtk.StackSidebar()
        side.set_stack(self.stack)
        side.add_css_class("sidebar")

        root = box(spacing=0)
        main = box(vertical=False, spacing=0)
        main.append(side)
        self.stack.set_hexpand(True)
        main.append(self.stack)
        main.set_vexpand(True)
        root.append(main)
        self.msg = label("", css=("statusbar",), wrap=True)
        root.append(self.msg)
        self.set_child(root)

        self.build_overview()
        self.build_switches()
        self.build_allowlist()
        self.build_logging()
        self.build_activity()
        if opts.page:
            self.stack.set_visible_child_name(opts.page)

        self.pending_confirm = None
        self.load_config()
        self.refresh()
        GLib.timeout_add_seconds(max(1, opts.interval), self.tick)
        if opts.selftest:
            from .selftest import SelfTest
            SelfTest(self, opts.selftest).start()

    # --- config file -------------------------------------------------------

    def load_config(self):
        self.loading = True
        try:
            self.data = ce.load(self.path)
            if not self.client.addr:
                self.client.addr = str((self.data.get("status") or {}).get("listen", "") or "")
            self.say("config: %s%s" % (self.path, "" if ce.ROUND_TRIP else "  (PyYAML mode: saving drops comments)"))
        except FileNotFoundError:
            self.data = {}
            self.say("no config at %s yet; saving will create it. Search order: %s" % (self.path, ", ".join(ce.config_candidates())), "warn")
        except Exception as e:  # noqa: BLE001
            self.data = {}
            self.say("cannot read %s: %s" % (self.path, e), "error")
        self.fill_switches()
        self.fill_allowlist()
        self.fill_logging()
        self.loading = False
        self.set_dirty(False)

    def set_dirty(self, d=True):
        if self.loading:
            return
        self.dirty = d
        self.save_btn.set_sensitive(d)

    def on_save(self, *_):
        ok, msg = ce.save(self.data, self.path)
        if not ok:
            self.say(msg, "error")
            return
        self.set_dirty(False)
        if self.client.addr:
            rok, rmsg = self.safe(self.client.reload)
            self.say(msg + ". " + (rmsg if rok else "reload: %s (the gateway also re-reads the file within 15 s)" % rmsg),
                     "ok" if rok else "warn")
        else:
            self.say(msg + ". No status endpoint configured; the gateway picks the change up within 15 s.", "ok")
        self.load_config()
        self.refresh()

    def say(self, text, kind="info"):
        self.msg.set_text(text)
        for k in ("info", "ok", "warn", "error"):
            self.msg.remove_css_class("msg-" + k)
        self.msg.add_css_class("msg-" + kind)

    @staticmethod
    def safe(fn):
        try:
            return fn()
        except Exception as e:  # noqa: BLE001
            return False, str(e)

    # --- live status -------------------------------------------------------

    def tick(self):
        if not self.paused:
            self.refresh()
        return True

    def refresh(self):
        def work():
            try:
                st = self.client.status()
                rec = self.client.recent(200)
                GLib.idle_add(self.apply_status, st, rec, None)
            except Exception as e:  # noqa: BLE001
                GLib.idle_add(self.apply_status, None, None, str(e))
        threading.Thread(target=work, daemon=True).start()

    def apply_status(self, st, rec, err):
        for c in ("conn-ok", "conn-down", "conn-unknown"):
            self.conn.remove_css_class(c)
        if err:
            self.status = None
            self.conn.set_text("gateway: not reachable")
            self.conn.add_css_class("conn-down")
            self.conn.set_tooltip_text(err)
        else:
            self.status = st
            self.conn.set_text("gateway %s: running" % st.get("version", "?"))
            self.conn.add_css_class("conn-ok")
            self.conn.set_tooltip_text(self.client.addr)
        self.fill_overview()
        self.fill_effective()
        self.fill_log_stats()
        self.fill_activity(rec or [])
        return False

    # --- overview ----------------------------------------------------------

    def build_overview(self):
        sc, p = page("Overview", "Live state from the gateway's status endpoint. Counters run even with the log off.")
        self.ov = box(spacing=10)
        p.append(self.ov)
        self.stack.add_titled(sc, "overview", "Overview")

    def fill_overview(self):
        clear(self.ov)
        st = self.status
        if not st:
            self.ov.append(label("The gateway is not reachable at %s." % (self.client.addr or "(no status.listen in config)"), css=("warn",), wrap=True))
            self.ov.append(label("Start it with: pqcgate run -c %s\nand set status.listen: 127.0.0.1:8787 in the config." % self.path, css=("mono",), selectable=True))
            return
        g = Gtk.Grid(column_spacing=18, row_spacing=4)
        rows = [("Config", st.get("config", "")), ("Started", st.get("started", "")), ("Clock", "%s (%s)" % (st.get("now", ""), st.get("timezone", ""))),
                ("Log", self.log_summary(st.get("log") or {}))]
        for i, (k, v) in enumerate(rows):
            g.attach(label(k, css=("key",)), 0, i, 1, 1)
            g.attach(label(str(v), selectable=True, wrap=True), 1, i, 1, 1)
        self.ov.append(g)

        totals = {}
        for k, n in ((st.get("counters") or {}).get("decisions") or {}).items():
            v = k.rsplit("/", 1)[-1]
            totals[v] = totals.get(v, 0) + n
        tiles = box(vertical=False, spacing=10)
        for v in ("pass", "allowlisted", "violation", "reject"):
            t = box(spacing=2, css=("tile", "verdict-" + v))
            t.append(label(str(totals.get(v, 0)), css=("tile-num",)))
            t.append(label(v, css=("tile-label",)))
            tiles.append(t)
        self.ov.append(label("Sessions since start", css=("section",)))
        self.ov.append(tiles)

        self.ov.append(label("Listeners", css=("section",)))
        lg = Gtk.Grid(column_spacing=18, row_spacing=2)
        for j, h in enumerate(("name", "protocol", "bound", "switch", "backend")):
            lg.attach(label(h, css=("key",)), j, 0, 1, 1)
        for i, l in enumerate(st.get("listeners") or [], start=1):
            for j, k in enumerate(("name", "protocol", "bound", "switch", "backend")):
                lg.attach(label(str(l.get(k) or "-"), css=("mono",)), j, i, 1, 1)
        self.ov.append(lg)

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
        sc, p = page("Switches", "off: not checked.  report: allowed and logged.  enforce: non-PQC sessions are refused.\n"
                     "The global switch can only raise the others, never lower them.")
        grid = Gtk.Grid(column_spacing=16, row_spacing=6)
        for j, h in enumerate(("switch", "mode in config", "effective now", "")):
            grid.attach(label(h, css=("key",)), j, 0, 1, 1)
        for i, name in enumerate(("global",) + ce.SWITCHES, start=1):
            nm = label("global (cover everything)" if name == "global" else name, css=("switch-name",) + (("global",) if name == "global" else ()))
            dd = Gtk.DropDown.new_from_strings(list(ce.MODES))
            dd.connect("notify::selected", self.on_mode, name)
            eff = label("", css=("mode",))
            note = label("", css=("dim",))
            grid.attach(nm, 0, i, 1, 1)
            grid.attach(dd, 1, i, 1, 1)
            grid.attach(eff, 2, i, 1, 1)
            grid.attach(note, 3, i, 1, 1)
            self.mode_drops[name] = (dd, note)
            self.eff_labels[name] = eff
        p.append(grid)
        self.stack.add_titled(sc, "switches", "Switches")

    def fill_switches(self):
        for name, (dd, note) in self.mode_drops.items():
            dd.set_selected(ce.MODES.index(ce.get_mode(self.data, name)) if ce.get_mode(self.data, name) in ce.MODES else 0)
            note.set_text("has a schedule: the effective mode follows it" if ce.has_schedule(self.data, name) else "")

    def fill_effective(self):
        eff = {s["name"]: s for s in (self.status or {}).get("switches", [])}
        for name, lb in self.eff_labels.items():
            for m in ce.MODES:
                lb.remove_css_class("mode-" + m)
            s = eff.get(name)
            if not s:
                lb.set_text("?")
                continue
            lb.set_text(s["effective"] + ("  (raised by global)" if s.get("from_global") else ""))
            lb.add_css_class("mode-" + s["effective"])

    def on_mode(self, dd, _pspec, name):
        if self.loading:
            return
        mode = ce.MODES[dd.get_selected()]
        if name == "global" and mode != "off" and ce.get_mode(self.data, "global") != mode:
            self.confirm(
                "Turn the global switch to %s?" % mode,
                "This raises every protocol switch to at least %s. In enforce, every SMTP, IMAP, POP3, XMPP, LDAP, "
                "TLS, DNSSEC and Kerberos session that is not PQC-secured is refused, which today is most of them. "
                "Report mode first shows what enforce would break." % mode,
                lambda ok: self.apply_mode(name, mode) if ok else self.fill_switches())
            return
        self.apply_mode(name, mode)

    def apply_mode(self, name, mode):
        ce.set_mode(self.data, name, mode)
        self.set_dirty()

    def confirm(self, title, body, cb):
        w = Gtk.Window(transient_for=self, modal=True, title=title)
        w.add_css_class("confirm")
        b = box(spacing=12, css=("page",))
        b.append(label(title, css=("page-title",)))
        b.append(label(body, wrap=True))
        row = box(vertical=False, spacing=8)
        row.set_halign(Gtk.Align.END)
        no = Gtk.Button(label="Cancel")
        yes = Gtk.Button(label="Yes, change it")
        yes.add_css_class("destructive-action")
        no.connect("clicked", lambda *_: (w.destroy(), cb(False)))
        yes.connect("clicked", lambda *_: (w.destroy(), cb(True)))
        row.append(no)
        row.append(yes)
        b.append(row)
        w.set_child(b)
        w.set_default_size(460, -1)
        self.pending_confirm = (w, cb)
        w.present()

    # --- allowlist ---------------------------------------------------------

    def build_allowlist(self):
        sc, p = page("Allowlist", "Peers exempt everywhere (still logged as allowlisted). Domains: exact, .suffix or *.wildcard. "
                     "Entries with an expiry or note are edited in the file.")
        self.allow = {}
        for kind, hint in (("domains", "partner.example or .bank.example"), ("cidrs", "192.0.2.0/24 or 2001:db8::/32")):
            p.append(label(kind, css=("section",)))
            lb = Gtk.ListBox()
            lb.add_css_class("boxed-list")
            p.append(lb)
            row = box(vertical=False)
            e = Gtk.Entry(placeholder_text=hint)
            e.set_hexpand(True)
            add = Gtk.Button(label="Add")
            add.connect("clicked", self.on_allow_add, kind, e)
            e.connect("activate", lambda en, k=kind: self.on_allow_add(None, k, en))
            row.append(e)
            row.append(add)
            p.append(row)
            self.allow[kind] = lb
        self.stack.add_titled(sc, "allowlist", "Allowlist")

    def fill_allowlist(self):
        for kind, lb in self.allow.items():
            clear(lb)
            items = ce.allowlist(self.data, kind)
            if not items:
                lb.append(label("(none)", css=("dim",)))
            for i, s in enumerate(items):
                r = box(vertical=False)
                t = label(s, css=("mono",))
                t.set_hexpand(True)
                rm = Gtk.Button(label="Remove")
                rm.connect("clicked", self.on_allow_rm, kind, i)
                r.append(t)
                r.append(rm)
                lb.append(r)

    def on_allow_add(self, _b, kind, entry):
        try:
            ce.allowlist_add(self.data, kind, entry.get_text())
        except ValueError as e:
            self.say(str(e), "warn")
            return
        entry.set_text("")
        self.fill_allowlist()
        self.set_dirty()

    def on_allow_rm(self, _b, kind, i):
        ce.allowlist_remove(self.data, kind, i)
        self.fill_allowlist()
        self.set_dirty()

    # --- logging -----------------------------------------------------------

    def build_logging(self):
        sc, p = page("Logging", "Every session is a decision, so the log grows fast. Batching folds routine verdicts into one "
                     "summary line per switch, verdict, group and reason each interval, with counts and sample clients. "
                     "Refusals and violations stay individual unless you choose otherwise.")
        g = Gtk.Grid(column_spacing=16, row_spacing=8)
        r = 0

        def row(name, w, hint=""):
            nonlocal r
            g.attach(label(name, css=("key",)), 0, r, 1, 1)
            w.set_valign(Gtk.Align.CENTER)
            w.set_halign(Gtk.Align.START)
            g.attach(w, 1, r, 1, 1)
            if hint:
                h = label(hint, css=("dim", "hint"), wrap=True)
                h.set_max_width_chars(90)
                g.attach(h, 1, r + 1, 1, 1)
                r += 1
            r += 1

        self.lg_enabled = Gtk.Switch(halign=Gtk.Align.START)
        self.lg_enabled.connect("notify::active", self.on_log)
        row("Logging", self.lg_enabled, "off writes nothing at all; counters and this panel keep working")
        self.lg_preset = Gtk.DropDown.new_from_strings(list(ce.PRESETS))
        self.lg_preset.connect("notify::selected", self.on_log)
        row("Preset", self.lg_preset, "none: every event.  balanced: batch passes each minute, max 500/s.  quiet: warnings up, batch 5 min, max 100/s.")
        self.lg_level = Gtk.DropDown.new_from_strings(["(preset)"] + list(ce.LEVELS))
        self.lg_level.connect("notify::selected", self.on_log)
        row("Minimum level", self.lg_level, "info: everything.  warn: refusals, violations, handshake failures.  error: backend and config errors. Lifecycle lines are always kept.")
        self.lg_batch_on = Gtk.CheckButton(label="override preset")
        self.lg_batch_on.connect("toggled", self.on_log)
        self.lg_batch = Gtk.SpinButton.new_with_range(0, 86400, 5)
        self.lg_batch.connect("value-changed", self.on_log)
        bb = box(vertical=False)
        bb.append(self.lg_batch_on)
        bb.append(self.lg_batch)
        bb.append(label("seconds (0 = no batching)", css=("dim",)))
        row("Batch interval", bb)
        vb = box(vertical=False)
        self.lg_verdicts = {}
        for v in ce.VERDICTS:
            cb = Gtk.CheckButton(label=v)
            cb.connect("toggled", self.on_log)
            vb.append(cb)
            self.lg_verdicts[v] = cb
        row("Batch verdicts", vb, "which decisions go into summaries")
        self.lg_sample = {}
        sb = box(vertical=False)
        for v in ("pass", "violation"):
            s = Gtk.SpinButton.new_with_range(1, 100000, 1)
            s.connect("value-changed", self.on_log)
            sb.append(label(v + " 1 in", css=("dim",)))
            sb.append(s)
            self.lg_sample[v] = s
        row("Sampling", sb, "keep 1 in N individual lines (1 = keep all); applies to verdicts not batched")
        self.lg_rate_on = Gtk.CheckButton(label="override preset")
        self.lg_rate_on.connect("toggled", self.on_log)
        self.lg_rate = Gtk.SpinButton.new_with_range(0, 1000000, 10)
        self.lg_rate.connect("value-changed", self.on_log)
        self.lg_burst = Gtk.SpinButton.new_with_range(0, 1000000, 10)
        self.lg_burst.connect("value-changed", self.on_log)
        rb = box(vertical=False)
        for w in (self.lg_rate_on, self.lg_rate, label("lines/s, burst", css=("dim",)), self.lg_burst):
            rb.append(w)
        row("Rate limit", rb, "0 = unlimited; drops are counted and reported in a log_dropped line")
        p.append(g)
        p.append(label("Since start", css=("section",)))
        self.lg_stats = label("", css=("mono",), selectable=True)
        p.append(self.lg_stats)
        self.stack.add_titled(sc, "logging", "Logging")

    def fill_logging(self):
        s = ce.log_settings(self.data)
        self.lg_enabled.set_active(s["enabled"])
        self.lg_preset.set_selected(ce.PRESETS.index(s["reduction"]) if s["reduction"] in ce.PRESETS else 0)
        self.lg_level.set_selected((ce.LEVELS.index(s["level"]) + 1) if s["level"] in ce.LEVELS else 0)
        self.lg_batch_on.set_active(s["batch_interval"] is not None)
        self.lg_batch.set_value(s["batch_interval"] or 0)
        for v, cb in self.lg_verdicts.items():
            cb.set_active(v in s["batch_verdicts"])
        for v, sp in self.lg_sample.items():
            sp.set_value(s["sample"].get(v, 1))
        self.lg_rate_on.set_active(s["rate_per_second"] is not None)
        self.lg_rate.set_value(float(s["rate_per_second"] or 0))
        self.lg_burst.set_value(float(s["burst"] or 0))
        self.sync_log_sensitivity()

    def sync_log_sensitivity(self):
        on = self.lg_enabled.get_active()
        for w in (self.lg_preset, self.lg_level, self.lg_batch_on, self.lg_rate_on, *self.lg_sample.values()):
            w.set_sensitive(on)
        self.lg_batch.set_sensitive(on and self.lg_batch_on.get_active())
        for cb in self.lg_verdicts.values():
            cb.set_sensitive(on and self.lg_batch_on.get_active())
        self.lg_rate.set_sensitive(on and self.lg_rate_on.get_active())
        self.lg_burst.set_sensitive(on and self.lg_rate_on.get_active())

    def on_log(self, *_):
        self.sync_log_sensitivity()
        if self.loading:
            return
        lvl = self.lg_level.get_selected()
        try:
            ce.set_log(
                self.data,
                enabled=self.lg_enabled.get_active(),
                reduction=ce.PRESETS[self.lg_preset.get_selected()],
                level="" if lvl == 0 else ce.LEVELS[lvl - 1],
                batch_interval=int(self.lg_batch.get_value()) if self.lg_batch_on.get_active() else -1,
                batch_verdicts=[v for v, cb in self.lg_verdicts.items() if cb.get_active()] if self.lg_batch_on.get_active() else None,
                sample={v: int(sp.get_value()) for v, sp in self.lg_sample.items()},
                rate_per_second=self.lg_rate.get_value() if self.lg_rate_on.get_active() else -1,
                burst=int(self.lg_burst.get_value()),
            )
        except ValueError as e:
            self.say(str(e), "warn")
            return
        self.set_dirty()

    def fill_log_stats(self):
        c = (self.status or {}).get("counters")
        if not c:
            self.lg_stats.set_text("(gateway not reachable)")
            return
        total = sum((c.get("events") or {}).values())
        self.lg_stats.set_text(
            "events seen %d   written %d   batched %d   summaries %d\n"
            "sampled out %d   rate-dropped %d   below level %d   not written (log off) %d" % (
                total, c.get("written", 0), c.get("batched", 0), c.get("summaries_written", 0),
                c.get("sampled_out", 0), c.get("rate_dropped", 0), c.get("filtered_by_level", 0), c.get("not_written_log_off", 0)))

    # --- activity ----------------------------------------------------------

    def build_activity(self):
        sc, p = page("Activity", "Recent decisions, newest first, kept in the gateway's memory (log.recent).")
        bar = box(vertical=False)
        self.act_filter = Gtk.DropDown.new_from_strings(["all"] + list(ce.VERDICTS))
        self.act_filter.connect("notify::selected", lambda *_: self.refresh())
        pause = Gtk.ToggleButton(label="Pause")
        pause.connect("toggled", lambda b: setattr(self, "paused", b.get_active()))
        bar.append(label("verdict", css=("dim",)))
        bar.append(self.act_filter)
        bar.append(pause)
        p.append(bar)
        self.act = Gtk.ListBox()
        self.act.add_css_class("activity")
        p.append(self.act)
        self.stack.add_titled(sc, "activity", "Activity")

    def fill_activity(self, rec):
        clear(self.act)
        sel = self.act_filter.get_selected()
        want = None if sel == 0 else ce.VERDICTS[sel - 1]
        shown = 0
        for d in rec:
            v = d.get("verdict", "")
            if want and v != want:
                continue
            r = box(vertical=False, spacing=12, css=("act-row",))
            r.append(label(str(d.get("ts", ""))[11:19], css=("mono", "dim")))
            r.append(label(v, css=("pill", "verdict-" + v)))
            r.append(label(str(d.get("switch", "")), css=("mono",)))
            r.append(label(str(d.get("client", "")), css=("mono",)))
            r.append(label(str(d.get("group") or d.get("tls") or ""), css=("mono",)))
            why = label(str(d.get("reason", "")), css=("dim",))
            why.set_ellipsize(3)  # Pango.EllipsizeMode.END
            why.set_hexpand(True)
            why.set_tooltip_text(str(d.get("reason", "")))
            r.append(why)
            self.act.append(r)
            shown += 1
            if shown >= 200:
                break
        if shown == 0:
            self.act.append(label("(no decisions yet)" if self.status else "(gateway not reachable)", css=("dim",)))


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
    ap = argparse.ArgumentParser(prog="pqcgate-gtk", description=__doc__.splitlines()[0])
    ap.add_argument("-c", "--config", help="config file (default: same search as pqcgate: $PQCGATE_CONFIG, ~/.config/pqcgate, /etc/xdg, /etc/pqcgate)")
    ap.add_argument("--status", help="status endpoint, e.g. 127.0.0.1:8787 or unix:/run/pqcgate/status.sock (default: status.listen from the config)")
    ap.add_argument("--css", help="extra stylesheet applied on top of style.css and ~/.config/pqcgate/ui.css")
    ap.add_argument("--interval", type=int, default=2, help="refresh seconds")
    ap.add_argument("--page", choices=("overview", "switches", "allowlist", "logging", "activity"))
    ap.add_argument("--selftest", metavar="DIR", help=argparse.SUPPRESS)  # scripted UI test, screenshots into DIR
    opts = ap.parse_args(argv)
    app = Gtk.Application(application_id=APP_ID, flags=Gio.ApplicationFlags.NON_UNIQUE)

    def activate(a):
        load_css(opts.css)
        Panel(a, opts).present()

    app.connect("activate", activate)
    rc = app.run([sys.argv[0]])
    if opts.selftest:
        from . import selftest
        return 1 if selftest.EXIT is None else selftest.EXIT
    return rc
