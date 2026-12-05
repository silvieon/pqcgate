"""Scripted end-to-end check of the app against a running gateway.

Drives the real widgets (combo rows, entries, the listener editor, the Save
button), checks the gateway picked the change up through its status endpoint,
and saves a PNG of each page into DIR. With --setup it instead walks the setup
assistant ("Just for me") and checks the config it wrote. Used by
test/integration/ui-gtk.sh; prints "UI PASS: ..." / "UI FAIL: ..." lines and
exits 0 only if all passed.
"""

import os
import shutil
import subprocess

import gi

from gi.repository import GLib, Gtk

from . import config_edit as ce

EXIT = None


class SelfTest:
    def __init__(self, win, outdir, setup=False):
        self.w = win
        self.out = outdir
        self.fails = 0
        self.setup = setup
        os.makedirs(outdir, exist_ok=True)

    def check(self, ok, what):
        print(("UI PASS: " if ok else "UI FAIL: ") + what, flush=True)
        if not ok:
            self.fails += 1
        return ok

    def shot(self, name, win=None, tries=10):
        """Save a PNG of win (default: the main window) once it is drawn."""
        w = win or self.w
        if w.get_width() == 0 or not w.get_mapped():
            if tries:
                GLib.timeout_add(300, lambda: self.shot(name, win, tries - 1) and False)
            return False
        path = os.path.join(self.out, name + ".png")
        if not native_render():
            # PyGObject < 3.44 can't pass a GskRenderNode back to GTK: grab the X screen instead.
            if shutil.which("import"):
                subprocess.run(["import", "-window", "root", path], check=False, timeout=20)
                self.check(os.path.exists(path) and os.path.getsize(path) > 1000, "screenshot " + path + " (X grab)")
            return False
        paint = Gtk.WidgetPaintable.new(w)
        snap = Gtk.Snapshot()
        paint.snapshot(snap, w.get_width(), w.get_height())
        node = snap.to_node()
        if node is None:
            if tries:
                GLib.timeout_add(300, lambda: self.shot(name, win, tries - 1) and False)
            else:
                self.check(False, "screenshot %s: empty render" % name)
            return False
        w.get_native().get_renderer().render_texture(node, None).save_to_png(path)
        self.check(os.path.getsize(path) > 1000, "screenshot " + path)
        return False

    def later(self, ms, fn):
        GLib.timeout_add(ms, lambda: fn() and False)

    def start(self):
        self.t = 0
        if self.setup:
            self.steps = [self.wait_mapped, self.setup_open, self.setup_scope, self.setup_protocol,
                          self.setup_addresses, self.setup_cert, self.setup_mode, self.setup_review,
                          self.setup_finish, self.setup_verify, self.done]
        else:
            self.steps = [self.wait_status, self.overview, self.switches, self.global_cancel, self.allow,
                          self.listeners, self.listener_edit, self.logging, self.save, self.wait_reload,
                          self.verify, self.activity, self.done]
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

    def page(self, name):
        self.w.show_page(name)

    # --- main window against a running gateway ---

    def wait_status(self):
        return None if self.w.status is not None and self.w.get_mapped() and self.w.get_width() > 0 else False

    def overview(self):
        self.page("overview")
        self.check(self.w.conn.has_css_class("conn-ok"), "connected to the gateway's status endpoint")
        self.check(self.w.tiles["pass"].get_text().isdigit(), "session counters shown")
        self.later(400, lambda: self.shot("1-overview"))

    def switches(self):
        self.page("switches")
        self.w.mode_rows["imap"].set_selected(1)  # report
        self.check(self.w.save_btn.get_sensitive(), "changing a switch enables Save")
        self.later(400, lambda: self.shot("2-switches"))

    def global_cancel(self):
        self.w.mode_rows["global"].set_selected(2)  # enforce: asks first
        pc = self.w.pending_confirm
        if self.check(pc is not None, "global enforce asks for confirmation"):
            self.shot("3-global-confirm", pc[0])
            self.later(600, lambda: (pc[1](False), self.check(self.w.mode_rows["global"].get_selected() == 0,
                                                              "cancel leaves global off")))
        return None

    def allow(self):
        if self.w.pending_confirm is not None:
            return False
        self.page("allowlist")
        self.w.on_allow_add(None, "domains", _Text("ui-added.example"))
        self.check("ui-added.example" in ce.allowlist(self.w.data, "domains"), "allowlist entry added")
        g, rows, _e = self.w.allow["domains"]
        self.check(any(r.get_title() == "ui-added.example" for r in rows), "allowlist entry shown")
        self.later(400, lambda: self.shot("4-allowlist"))

    def listeners(self):
        self.page("listeners")
        self.w.edit_listener(None)
        d = self.w.listener_dialog
        d.proto.set_selected(ce.PROTOCOLS.index("dns"))
        self.check(d.e["listen"].get_text() == "0.0.0.0:53", "editor suggests the usual DNS address")
        self.check(not d.tls.get_visible(), "editor hides TLS for DNS")
        d.e["name"].set_text("ui-dns")
        d.e["listen"].set_text("127.0.0.1:3553")
        d.e["backend"].set_text("127.0.0.1:3554")
        self.later(600, lambda: self.shot("5-listener-editor", d.w))
        self.later(1500, lambda: (self.check(d.save(), "editor accepts the listener"),
                                  self.later(400, lambda: self.shot("6-listeners"))))
        return None

    def listener_edit(self):
        names = [x["name"] for x in ce.listeners(self.w.data)]
        if "ui-dns" not in names:
            return False
        self.check(any(r.get_title() == "ui-dns" for r in self.w.lst_rows), "new listener listed")
        # An edit that the editor must refuse: TLS protocol without a certificate.
        self.w.edit_listener(names.index("ui-dns"))
        d = self.w.listener_dialog
        d.proto.set_selected(ce.PROTOCOLS.index("imap"))
        self.check(d.e["listen"].get_text() == "127.0.0.1:3553", "typed-in address kept on protocol change")
        self.check(not d.save(), "editor refuses IMAP without a certificate")
        d.w.close()

    def logging(self):
        self.page("logging")
        self.w.lg_preset.set_selected(ce.PRESETS.index("balanced"))
        self.w.lg_sample["violation"].set_value(10)
        self.later(400, lambda: self.shot("7-logging"))

    def save(self):
        self.w.on_save()
        self.check(not self.w.save_btn.get_sensitive(), "save succeeded: " + self.w.last_msg.splitlines()[0])

    def wait_reload(self):
        lg = (self.w.status or {}).get("log") or {}
        return None if lg.get("reduction") == "balanced" else False

    def verify(self):
        st = self.w.status
        eff = {s["name"]: s["effective"] for s in st["switches"]}
        self.check(eff.get("imap") == "report", "gateway now reports imap=report")
        self.check(eff.get("global") == "off", "gateway global still off")
        self.check(st["log"]["reduction"] == "balanced" and st["log"]["sample"].get("violation") == 10,
                   "gateway log settings: balanced, violation 1 in 10")
        doms = [str(d) for d in (st.get("allowlist") or {}).get("Domains") or []]
        self.check(any("ui-added.example" in d for d in doms), "gateway allowlist has the new domain")
        self.check(any(x.get("name") == "ui-dns" for x in st.get("listeners") or []), "gateway runs the new listener")
        with open(self.w.path) as f:
            txt = f.read()
        if ce.ROUND_TRIP:
            self.check("# KEEP-THIS-COMMENT" in txt, "comments in the config file survived the save")

    def activity(self):
        self.page("activity")
        self.w.refresh()
        self.later(1500, lambda: (self.shot("8-activity"),
                                  self.check(len(self.w.act_rows) > 0, "activity list filled")))

    # --- the setup assistant ---

    def wait_mapped(self):
        return None if self.w.get_mapped() and self.w.get_width() > 0 else False

    def setup_open(self):
        self.d = self.w.open_setup()
        self.later(600, lambda: self.shot("s1-scope", self.d.w))

    def next(self, expect):
        self.d.go(1)
        st = self.d.steps()
        return self.check(st[self.d.i] == expect, "setup moves on to " + expect)

    def setup_scope(self):
        self.d.scope_btn["user"].set_active(True)
        self.check(self.d.scope == "user", "setup: just for me")
        self.next("protocol")

    def setup_protocol(self):
        self.d.proto_btn["submission"].set_active(True)
        self.later(300, lambda: self.shot("s2-protocol", self.d.w))
        self.later(900, lambda: self.next("addresses"))
        return None

    def setup_addresses(self):
        if self.d.steps()[self.d.i] != "addresses":
            return False
        self.check(self.d.listen.get_text() == "127.0.0.1:20587", "user setup suggests a port above 1024: " + self.d.listen.get_text())
        self.d.listen.set_text("127.0.0.1:587")
        self.d.go(1)
        self.check(self.d.steps()[self.d.i] == "addresses", "setup refuses port 587 for a per-user gateway")
        self.d.listen.set_text("127.0.0.1:3587")
        self.d.backend.set_text("127.0.0.1:3588")
        self.later(300, lambda: self.shot("s3-addresses", self.d.w))
        self.later(900, lambda: self.next("certificate"))

    def setup_cert(self):
        if self.d.steps()[self.d.i] != "certificate":
            return False
        self.d.cert_btn["self"].set_active(True)
        self.d.host.set_text("mx.test")
        self.later(300, lambda: self.shot("s4-certificate", self.d.w))
        self.later(900, lambda: self.next("mode"))

    def setup_mode(self):
        if self.d.steps()[self.d.i] != "mode":
            return False
        self.d.mode_btn["report"].set_active(True)
        self.next("review")

    def setup_review(self):
        buf = self.d.review.get_buffer()
        text = buf.get_text(buf.get_start_iter(), buf.get_end_iter(), False)
        self.check("submission" in text and "127.0.0.1:3587" in text, "review shows the config")
        self.d.start_row.set_active(False)
        self.later(300, lambda: self.shot("s5-review", self.d.w))

    def setup_finish(self):
        if getattr(self, "finishing", False):
            return None if self.w.path != self.before else False
        self.before = self.w.path
        self.finishing = True
        self.d.go(1)
        if getattr(self.d, "error", None):
            self.check(False, "setup finished: " + self.d.error)
            return None
        return False

    def setup_verify(self):
        cfg = self.w.path
        self.check(os.path.isfile(cfg), "setup wrote " + cfg)
        ok, out = ce.check(cfg)
        self.check(ok is True, "pqcgate check accepts the new config: " + out.splitlines()[0] if out else "")
        d = os.path.dirname(cfg)
        self.check(os.path.isfile(os.path.join(d, "selfsigned-cert.pem")), "self-signed certificate written")
        data = ce.load(cfg)
        self.check(ce.get_mode(data, "submission") == "report", "submission switch in report")
        self.check([x["name"] for x in ce.listeners(data)] == ["submission"], "one listener, named submission")
        self.later(800, lambda: self.shot("s6-after-setup"))

    def done(self):
        GLib.timeout_add(3000, self.quit)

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
