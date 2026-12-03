"""Scripted end-to-end check of the panel against a running gateway.

Drives the real widgets (dropdowns, entries, the Save button), checks the
gateway picked the change up through its status endpoint, and saves a PNG of
each page into DIR. Used by test/integration/ui-gtk.sh; prints
"UI PASS: ..." / "UI FAIL: ..." lines and exits 0 only if all passed.
"""

import os
import shutil
import subprocess

import gi

from gi.repository import GLib, Gtk

EXIT = None


class SelfTest:
    def __init__(self, win, outdir):
        self.w = win
        self.out = outdir
        self.fails = 0
        self.steps = []
        os.makedirs(outdir, exist_ok=True)

    def check(self, ok, what):
        print(("UI PASS: " if ok else "UI FAIL: ") + what, flush=True)
        if not ok:
            self.fails += 1

    def shot(self, name, tries=10):
        w = self.w
        if w.get_width() == 0 or not w.get_mapped():
            if tries:
                GLib.timeout_add(300, lambda: self.shot(name, tries - 1) and False)
                return False

        width, height = w.get_width(), w.get_height()
        path = os.path.join(self.out, name + ".png")
        if not native_render():
            # PyGObject < 3.44 cannot pass GskRenderNode back to GTK; grab the X screen instead.
            if not shutil.which("import"):
                self.check(True, "screenshot %s skipped (old PyGObject, no ImageMagick)" % name)
                return False
            subprocess.run(["import", "-window", "root", path], check=False, timeout=20)
            self.check(os.path.exists(path) and os.path.getsize(path) > 1000, "screenshot " + path + " (X grab)")
            return False
        paint = Gtk.WidgetPaintable.new(w)
        snap = Gtk.Snapshot()
        paint.snapshot(snap, width, height)
        node = snap.to_node()
        if node is None:
            if tries:
                GLib.timeout_add(300, lambda: self.shot(name, tries - 1) and False)
                return False
            self.check(False, "screenshot %s: empty render" % name)
            return False
        tex = w.get_native().get_renderer().render_texture(node, None)
        tex.save_to_png(path)
        self.check(os.path.getsize(path) > 1000, "screenshot " + path)
        return False

    def start(self):
        self.t = 0
        self.steps = [self.wait_status, self.overview, self.switches, self.global_cancel, self.allow,
                      self.logging, self.save, self.wait_reload, self.verify, self.activity, self.done]
        GLib.timeout_add(1000, self.run)

    def run(self):
        if not self.steps:
            return False
        r = self.steps[0]()
        if r is not False:  # False = not ready yet, try again
            self.steps.pop(0)
            self.t = 0
        else:
            self.t += 1
            if self.t > 60:
                self.check(False, "timed out in " + self.steps[0].__name__)
                self.steps = [self.done]
        return True

    def wait_status(self):
        ready = self.w.status is not None and self.w.get_mapped() and self.w.get_width() > 0
        return None if ready else False

    def page(self, name):
        self.w.stack.set_visible_child_name(name)

    def overview(self):
        self.page("overview")
        self.check(self.w.conn.has_css_class("conn-ok"), "connected to gateway status endpoint")
        GLib.timeout_add(400, lambda: self.shot("1-overview") and False)

    def switches(self):
        self.page("switches")
        dd, _ = self.w.mode_drops["imap"]
        self.before_imap = dd.get_selected()
        dd.set_selected(1)  # report
        self.check(self.w.save_btn.get_sensitive(), "changing a switch enables Save")
        GLib.timeout_add(400, lambda: self.shot("2-switches") and False)

    def global_cancel(self):
        dd, _ = self.w.mode_drops["global"]
        dd.set_selected(2)  # enforce -> asks first
        pc = self.w.pending_confirm
        self.check(pc is not None, "global enforce asks for confirmation")
        if pc:
            self.shot_window(pc[0], "3-global-confirm")
            pc[0].destroy()
            pc[1](False)
        self.check(self.w.mode_drops["global"][0].get_selected() == 0, "cancel leaves global off")

    def shot_window(self, win, name):
        if not native_render():
            return

        def later():
            width, height = win.get_width() or 460, win.get_height() or 200
            paint = Gtk.WidgetPaintable.new(win)
            snap = Gtk.Snapshot()
            paint.snapshot(snap, width, height)
            node = snap.to_node()
            if node is not None and win.get_native():
                win.get_native().get_renderer().render_texture(node, None).save_to_png(os.path.join(self.out, name + ".png"))
            return False
        later()

    def allow(self):
        self.page("allowlist")
        self.w.on_allow_add(None, "domains", _Text("ui-added.example"))
        self.check("ui-added.example" in "".join(_texts(self.w.allow["domains"])), "allowlist entry shown")
        GLib.timeout_add(400, lambda: self.shot("4-allowlist") and False)

    def logging(self):
        self.page("logging")
        self.w.lg_preset.set_selected(1)  # balanced
        self.w.lg_sample["violation"].set_value(10)
        GLib.timeout_add(400, lambda: self.shot("5-logging") and False)

    def save(self):
        self.w.on_save()
        self.check(not self.w.save_btn.get_sensitive(), "save succeeded: " + self.w.msg.get_text().splitlines()[0])

    def wait_reload(self):
        st = self.w.status or {}
        lg = st.get("log") or {}
        return None if lg.get("reduction") == "balanced" else False

    def verify(self):
        st = self.w.status
        eff = {s["name"]: s["effective"] for s in st["switches"]}
        self.check(eff.get("imap") == "report", "gateway now reports imap=report")
        self.check(eff.get("global") == "off", "gateway global still off")
        self.check(st["log"]["reduction"] == "balanced" and st["log"]["sample"].get("violation") == 10, "gateway log settings: balanced, violation 1 in 10")
        doms = [str(d) for d in (st.get("allowlist") or {}).get("Domains") or []]
        self.check(any("ui-added.example" in d for d in doms), "gateway allowlist has the new domain")
        with open(self.w.path) as f:
            txt = f.read()
        from . import config_edit as ce
        if ce.ROUND_TRIP:
            self.check("# KEEP-THIS-COMMENT" in txt, "comments in the config file survived the save")

    def activity(self):
        self.page("activity")
        self.w.refresh()
        GLib.timeout_add(1200, lambda: self.shot("6-activity") and False)
        GLib.timeout_add(1300, lambda: self.check(self.w.act.get_first_child() is not None, "activity list filled") and False)

    def done(self):
        GLib.timeout_add(4000, self.quit)

    def quit(self):
        global EXIT
        print("UI RESULT: %s" % ("PASS" if self.fails == 0 else "%d FAILED" % self.fails), flush=True)
        EXIT = 0 if self.fails == 0 else 1
        self.w.get_application().quit()
        return False


def native_render():
    return gi.version_info >= (3, 44, 0)


class _Text:
    def __init__(self, t):
        self.t = t

    def get_text(self):
        return self.t

    def set_text(self, t):
        self.t = t


def _texts(widget):
    out = []
    c = widget.get_first_child()
    while c is not None:
        if isinstance(c, Gtk.Label):
            out.append(c.get_text())
        out.extend(_texts(c))
        c = c.get_next_sibling()
    return out
