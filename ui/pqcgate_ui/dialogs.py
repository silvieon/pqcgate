"""The listener editor and the first-run setup assistant."""

import os

from gi.repository import Adw, GLib, Gtk

from . import config_edit as ce
from .widgets import combo_row, entry_row, esc, radio_rows, spin_row, switch_row
from .widgets import choose_file

SELF_CERT = "/etc/pqcgate/selfsigned-cert.pem"  # where pqcgate-ui-helper writes the system pair
SELF_KEY = "/etc/pqcgate/selfsigned-key.pem"
USER_STATUS = "127.0.0.1:8788"  # 8787 is the system gateway's
SYSTEM_STATUS = "127.0.0.1:8787"


def dialog_window(parent, title, width, height):
    """An Adw.Window with a header bar and a toast overlay around body."""
    w = Adw.Window(transient_for=parent, modal=True, title=title)
    w.set_default_size(width, height)
    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
    hb = Adw.HeaderBar()
    box.append(hb)
    toasts = Adw.ToastOverlay(vexpand=True)
    box.append(toasts)
    w.set_content(box)
    return w, hb, toasts


def with_browse(row, editable, parent, title):
    b = Gtk.Button(icon_name="document-open-symbolic", valign=Gtk.Align.CENTER, tooltip_text="Choose a file")
    b.add_css_class("flat")
    b.connect("clicked", lambda *_: choose_file(parent, title, editable.set_text))
    row.add_suffix(b)


def toast(overlay, text):
    t = Adw.Toast(title=esc(text))
    t.set_timeout(5)
    overlay.add_toast(t)


class ListenerDialog:
    """Add or edit one listener. on_ok(listener dict) on Save."""

    def __init__(self, parent, cur, on_ok):
        self.on_ok = on_ok
        self.cur = dict(cur) if cur else None
        self.w, hb, self.toasts = dialog_window(parent, "Edit Listener" if cur else "Add Listener", 600, 720)
        hb.set_show_end_title_buttons(False)
        cancel = Gtk.Button(label="_Cancel", use_underline=True)
        cancel.connect("clicked", lambda *_: self.w.close())
        hb.pack_start(cancel)
        self.ok = Gtk.Button(label="_Apply" if cur else "_Add", use_underline=True)
        self.ok.add_css_class("suggested-action")
        self.ok.connect("clicked", lambda *_: self.save())
        hb.pack_end(self.ok)

        page = Adw.PreferencesPage()
        self.toasts.set_child(page)
        g = Adw.PreferencesGroup()
        self.proto = combo_row("Protocol", ce.PROTOCOLS)
        g.add(self.proto)
        self.e = {}
        r, self.e["name"] = entry_row("Name")
        g.add(r)
        self.switch = combo_row("Switch", ["default"] + list(ce.SWITCHES), "Which switch decides off, report or enforce")
        g.add(self.switch)
        page.add(g)

        g = Adw.PreferencesGroup(title="Addresses")
        self.listen_row, self.e["listen"] = entry_row("Listen on", hint="0.0.0.0:25")
        g.add(self.listen_row)
        self.backend_row, self.e["backend"] = entry_row("Backend (the real server)", hint="127.0.0.1:2525")
        g.add(self.backend_row)
        self.proxy_row, self.proxy = switch_row("Send the client address (PROXY protocol)",
                                                "Postfix and Dovecot can read it, so their logs show the real client")
        g.add(self.proxy_row)
        page.add(g)

        self.tls = Adw.PreferencesGroup(title="TLS", description="The certificate clients see. TLS ends here, so "
                                        "keep the backend on this host or a trusted network.")
        r, self.e["cert"] = entry_row("Certificate (PEM)")
        with_browse(r, self.e["cert"], self.w, "Certificate")
        self.tls.add(r)
        r, self.e["key"] = entry_row("Private key (PEM)")
        with_browse(r, self.e["key"], self.w, "Private key")
        self.tls.add(r)
        r, self.e["hostname"] = entry_row("Host name", hint="mx.example.org")
        self.tls.add(r)
        page.add(self.tls)

        self.out = Adw.PreferencesGroup(title="Outbound Delivery")
        self.verify = combo_row("Check the receiving server's certificate", ("none", "pkix"),
                                "none: any certificate, as most mail servers do today. pkix: a valid certificate for the MX name.")
        self.out.add(self.verify)
        r, self.e["helo_name"] = entry_row("HELO name", hint="mx.example.org")
        self.out.add(r)
        r, self.mx_port = spin_row("MX port", 0, 65535, 1, "0 = 25")
        self.out.add(r)
        page.add(self.out)

        c = self.cur or {"protocol": "smtp"}
        self.proto.set_selected(ce.PROTOCOLS.index(c["protocol"]) if c.get("protocol") in ce.PROTOCOLS else 0)
        self.last_suggest = ("", "")
        if self.cur:
            for k, e in self.e.items():
                e.set_text(str(c.get(k) or ""))
            self.proxy.set_active(bool(c.get("backend_proxy_protocol")))
            self.switch.set_selected((ce.SWITCHES.index(c["switch"]) + 1) if c.get("switch") in ce.SWITCHES else 0)
            self.verify.set_selected(1 if c.get("verify") == "pkix" else 0)
            self.mx_port.set_value(c.get("mx_port") or 0)
            self.last_suggest = ce.suggest(c["protocol"])[:2]
        self.on_proto()
        self.proto.connect("notify::selected", lambda *_: self.on_proto())

    def present(self):
        self.w.present()

    def protocol(self):
        return ce.PROTOCOLS[self.proto.get_selected()]

    def on_proto(self):
        p = self.protocol()
        self.proto.set_subtitle(esc(ce.describe(p)))
        listen, backend, proxy = ce.suggest(p)
        # Fill in the usual addresses, unless they were typed in.
        if self.e["listen"].get_text() in ("", self.last_suggest[0]):
            self.e["listen"].set_text(listen)
        if self.e["backend"].get_text() in ("", self.last_suggest[1]):
            self.e["backend"].set_text(backend)
            self.proxy.set_active(proxy)
        if not self.cur and self.e["name"].get_text() in ("",) + ce.PROTOCOLS:
            self.e["name"].set_text(p)
        self.last_suggest = (listen, backend)
        sw = ce.default_switch(p)
        self.switch.set_model(Gtk.StringList.new(["default (%s)" % sw] + list(ce.SWITCHES)))
        if self.cur and self.cur.get("switch") in ce.SWITCHES and self.switch.get_selected() == 0:
            self.switch.set_selected(ce.SWITCHES.index(self.cur["switch"]) + 1)
        self.backend_row.set_visible(ce.needs_backend(p))
        self.proxy_row.set_visible(ce.needs_backend(p))
        self.tls.set_visible(ce.needs_tls(p))
        self.out.set_visible(p == "smtp-outbound")

    def value(self):
        p = self.protocol()
        lst = dict(self.cur or {})
        lst.update({k: e.get_text().strip() for k, e in self.e.items()})
        lst["protocol"] = p
        sel = self.switch.get_selected()
        lst["switch"] = "" if sel == 0 else ce.SWITCHES[sel - 1]
        lst["backend_proxy_protocol"] = self.proxy.get_active()
        lst["verify"] = ("none", "pkix")[self.verify.get_selected()]
        lst["mx_port"] = int(self.mx_port.get_value())
        return lst

    def save(self):
        lst = self.value()
        err = ce.check_listener(lst)
        if err:
            toast(self.toasts, err)
            return False
        try:
            self.on_ok(lst)
        except ValueError as e:
            toast(self.toasts, str(e))
            return False
        self.w.close()
        return True


class SetupDialog:
    """First-run assistant: one listener in front of one server, how strict
    to start, then write the config and start the gateway."""

    STEPS = ("scope", "protocol", "addresses", "certificate", "mode", "review")

    def __init__(self, parent):
        self.parent = parent
        self.w, hb, self.toasts = dialog_window(parent, "Set Up PQC Gate", 640, 680)
        self.back = Gtk.Button(label="_Back", use_underline=True)
        self.back.connect("clicked", lambda *_: self.go(-1))
        hb.pack_start(self.back)
        self.next = Gtk.Button(label="_Next", use_underline=True)
        self.next.add_css_class("suggested-action")
        self.next.connect("clicked", lambda *_: self.go(1))
        hb.pack_end(self.next)
        self.title = Adw.WindowTitle(title="Set Up PQC Gate")
        hb.set_title_widget(self.title)
        self.stack = Gtk.Stack(transition_type=Gtk.StackTransitionType.SLIDE_LEFT_RIGHT)
        self.toasts.set_child(self.stack)
        self.helper = ce.find_helper()
        self.scope = "system" if self.helper else "user"
        self.proto = "smtp"
        self.mode = "report"
        self.certsrc = "self"
        self.busy = False
        for s in self.STEPS:
            getattr(self, "page_" + s)()
        self.i = 0
        self.show()

    def present(self):
        self.w.present()

    def add(self, name, page):
        self.stack.add_named(page, name)

    # --- pages ---

    def page_scope(self):
        p = Adw.PreferencesPage()
        g = Adw.PreferencesGroup(title="Where should PQC Gate run?",
                                 description="PQC Gate sits in front of a server and only lets sessions through that "
                                             "are on a post-quantum channel. This assistant sets it up for one server.")
        self.scope_btn = radio_rows(g, (
            ("system", "For this computer",
             "Runs as the pqcgate service, also when nobody is signed in. The config is "
             "/etc/pqcgate/pqcgate.yaml. Asks for an administrator password once."
             + ("" if self.helper else " Needs the pqcgate-ui package.")),
            ("user", "Just for me",
             "To try it out: the config is in your home folder and the gateway runs while PQC Gate is "
             "open. Ports below 1024 aren't available."),
        ), lambda k: setattr(self, "scope", k))
        self.scope_btn[self.scope].set_active(True)
        if not self.helper:
            self.scope_btn["system"].row.set_sensitive(False)
        p.add(g)
        self.add("scope", p)

    def page_protocol(self):
        p = Adw.PreferencesPage()
        g = Adw.PreferencesGroup(title="Which service should it protect?",
                                 description="You can add more listeners later, on the Listeners page.")
        self.proto_btn = radio_rows(g, [(x, x, ce.describe(x)) for x in ce.PROTOCOLS], self.set_proto)
        self.proto_btn[self.proto].set_active(True)
        p.add(g)
        self.add("protocol", p)

    def set_proto(self, k):
        self.proto = k
        if not hasattr(self, "listen"):
            return  # the addresses page isn't built yet
        listen, backend, proxy = ce.suggest(k)
        self.listen.set_text(self.user_port(listen))
        self.backend.set_text(backend)
        self.proxy.set_active(proxy)
        self.suggested = self.listen.get_text()

    def user_port(self, listen):
        """Just for me can't bind ports below 1024: suggest 20000 + port on
        loopback instead (20025 for SMTP)."""
        host, _, port = listen.rpartition(":")
        if self.scope == "user" and os.geteuid() != 0 and port.isdigit() and int(port) < 1024:
            return "127.0.0.1:%d" % (20000 + int(port))
        return listen

    def page_addresses(self):
        p = Adw.PreferencesPage()
        g = Adw.PreferencesGroup(title="Addresses",
                                 description="Clients connect to the gateway on the usual port. Move the real "
                                             "server to the backend address, so only the gateway is reachable from outside.")
        r, self.listen = entry_row("Gateway listens on")
        g.add(r)
        self.backend_row, self.backend = entry_row("Real server (backend)")
        g.add(self.backend_row)
        self.proxy_row, self.proxy = switch_row("Send the client address (PROXY protocol)",
                                                "Turn on only if the server is set up to expect it (Postfix "
                                                "smtpd_upstream_proxy_protocol, Dovecot haproxy_trusted_networks)")
        g.add(self.proxy_row)
        p.add(g)
        self.add("addresses", p)
        self.set_proto(self.proto)

    def page_certificate(self):
        p = Adw.PreferencesPage()
        self.cert_group = Adw.PreferencesGroup(title="Certificate",
                                               description="The certificate clients see when they start TLS.")
        self.cert_btn = radio_rows(self.cert_group, (
            ("self", "Create a self-signed certificate", "For testing: clients will warn about it, but the "
                                                         "post-quantum key exchange works the same"),
            ("mine", "Use my certificate", "PEM files, for example from Let's Encrypt"),
        ), self.set_certsrc)
        self.cert_btn["self"].set_active(True)
        self.cert_row, self.cert = entry_row("Certificate (PEM)")
        with_browse(self.cert_row, self.cert, self.w, "Certificate")
        self.cert_group.add(self.cert_row)
        self.key_row, self.key = entry_row("Private key (PEM)")
        with_browse(self.key_row, self.key, self.w, "Private key")
        self.cert_group.add(self.key_row)
        p.add(self.cert_group)
        g = Adw.PreferencesGroup()
        r, self.host = entry_row("This server's host name")
        self.host.set_text(GLib.get_host_name())
        g.add(r)
        p.add(g)
        self.set_certsrc("self")
        self.add("certificate", p)

    def set_certsrc(self, k):
        self.certsrc = k
        if not hasattr(self, "key_row"):
            return
        self.cert_row.set_sensitive(k == "mine")
        self.key_row.set_sensitive(k == "mine")

    def page_mode(self):
        p = Adw.PreferencesPage()
        g = Adw.PreferencesGroup(title="How strict to start?",
                                 description="Most mail and directory servers today don't offer post-quantum key "
                                             "exchange yet. Report shows what enforce would refuse, without refusing it.")
        self.mode_btn = radio_rows(g, (
            ("report", "Report (recommended)", "Let everything through and log what isn't post-quantum"),
            ("enforce", "Enforce", "Refuse sessions that aren't post-quantum"),
            ("off", "Off", "Pass everything through without checking"),
        ), lambda k: setattr(self, "mode", k))
        self.mode_btn["report"].set_active(True)
        p.add(g)
        self.add("mode", p)

    def page_review(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        for side in ("top", "bottom", "start", "end"):
            getattr(box, "set_margin_" + side)(18)
        self.review_text = Gtk.Label(xalign=0, wrap=True)
        box.append(self.review_text)
        sc = Gtk.ScrolledWindow(vexpand=True)
        sc.add_css_class("card")
        self.review = Gtk.TextView(editable=False, monospace=True, left_margin=12, top_margin=12, right_margin=12, bottom_margin=12)
        sc.set_child(self.review)
        box.append(sc)
        self.start_row = Gtk.CheckButton(label="Start the gateway now")
        self.start_row.set_active(True)
        box.append(self.start_row)
        self.add("review", box)

    # --- flow ---

    def steps(self):
        """The steps that apply: DNS and Kerberos have no certificate."""
        return [s for s in self.STEPS if s != "certificate" or self.proto not in ("dns", "kerberos")]

    def show(self):
        st = self.steps()
        name = st[self.i]
        self.stack.set_visible_child_name(name)
        self.title.set_subtitle("Step %d of %d" % (self.i + 1, len(st)))
        self.back.set_visible(self.i > 0)
        self.next.set_label("_Finish" if name == "review" else "_Next")
        if name == "addresses" and self.listen.get_text() == getattr(self, "suggested", None):
            self.set_proto(self.proto)  # the scope may have changed since
        if name == "certificate":
            tls = ce.needs_tls(self.proto)
            self.cert_group.set_visible(tls)
        if name == "review":
            self.fill_review()

    def paths(self):
        if self.scope == "system":
            return ce.SYSTEM_CONFIG, SELF_CERT, SELF_KEY, "/var/log/pqcgate/events.jsonl", SYSTEM_STATUS
        env = {k: v for k, v in os.environ.items() if k != "PQCGATE_CONFIG"}
        cfg = ce.config_candidates(env)[0]
        d = os.path.dirname(cfg)
        state = os.path.join(GLib.get_user_state_dir(), "pqcgate")
        return cfg, os.path.join(d, "selfsigned-cert.pem"), os.path.join(d, "selfsigned-key.pem"), \
            os.path.join(state, "events.jsonl"), USER_STATUS

    def config_text(self):
        cfg, scert, skey, log, status = self.paths()
        tls = ce.needs_tls(self.proto)
        cert, key = "", ""
        if tls:
            cert, key = (scert, skey) if self.certsrc == "self" else (self.cert.get_text().strip(), self.key.get_text().strip())
        return ce.new_config(self.proto, self.listen.get_text().strip(),
                             self.backend.get_text().strip() if ce.needs_backend(self.proto) else "",
                             proxy=self.proxy.get_active() and ce.needs_backend(self.proto), cert=cert, key=key,
                             hostname=self.host.get_text().strip(), mode=self.mode, log_file=log, status_listen=status)

    def fill_review(self):
        cfg = self.paths()[0]
        try:
            text = self.config_text()
        except ValueError as e:
            text = "# " + str(e)
        self.review.get_buffer().set_text(text)
        what = ["writes %s%s" % (cfg, " (the current one is kept as .bak)" if os.path.exists(cfg) else "")]
        if ce.needs_tls(self.proto) and self.certsrc == "self":
            what.append("creates a self-signed certificate")
        if self.scope == "system":
            what.append("turns on the pqcgate service and starts it. You'll be asked for an administrator password")
            self.start_row.set_visible(False)
        else:
            self.start_row.set_visible(True)
        self.review_text.set_text("Finish " + ", ".join(what) + ".")

    def check_page(self, name):
        """A sentence about what's missing on this page, or None."""
        if name == "addresses":
            if not self.listen.get_text().strip():
                return "The gateway needs an address to listen on."
            if ce.needs_backend(self.proto) and not self.backend.get_text().strip():
                return "Where is the real server? Enter its address."
            if self.listen.get_text().strip() == self.backend.get_text().strip():
                return "The gateway and the real server can't use the same address."
            if self.scope == "user" and os.geteuid() != 0:
                port = self.listen.get_text().strip().rpartition(":")[2]
                if port.isdigit() and int(port) < 1024:
                    return "Ports below 1024 need the system service. Pick 1024 or above, or go back and choose For this computer."
        if name == "certificate" and ce.needs_tls(self.proto) and self.certsrc == "mine":
            for f in (self.cert.get_text().strip(), self.key.get_text().strip()):
                if not f:
                    return "Choose the certificate and key files."
        if name == "certificate" and not self.host.get_text().strip() and self.proto == "smtp-outbound":
            return "Enter this server's host name."
        return None

    def go(self, d):
        if self.busy:
            return
        st = self.steps()
        if d > 0:
            err = self.check_page(st[self.i])
            if err:
                toast(self.toasts, err)
                return
            if st[self.i] == "review":
                self.finish()
                return
        self.i = max(0, min(len(st) - 1, self.i + d))
        self.show()

    def finish(self):
        try:
            text = self.config_text()
        except ValueError as e:
            toast(self.toasts, str(e))
            return
        cfg, scert, skey, log, _status = self.paths()
        self_signed = ce.needs_tls(self.proto) and self.certsrc == "self"
        host = self.host.get_text().strip() or "localhost"
        if self.scope == "system":
            installed = ce.service_state()[0]
            steps = ["enable", "start"] if installed else []
            self.set_busy(True)
            from .app import in_thread
            in_thread(lambda: ce.run_job(config_text=text, selfsigned_host=host if self_signed else None, service=steps),
                      lambda _r, e: self.done(cfg, e, False, installed))
            return
        try:
            os.makedirs(os.path.dirname(log), exist_ok=True)
            if self_signed:
                ce.self_signed_user(scert, skey, host)
            ok, msg = ce.save_text(text, cfg)
            err = None if ok else msg
        except (OSError, ce.HelperError) as e:
            err = str(e)
        self.done(cfg, err, self.start_row.get_active(), True)

    def set_busy(self, b):
        self.busy = b
        self.next.set_sensitive(not b)
        self.back.set_sensitive(not b)

    def done(self, cfg, err, start, installed):
        self.set_busy(False)
        if err:
            toast(self.toasts, "Not finished: %s" % str(err).splitlines()[0])
            self.error = str(err)
            return
        self.error = None
        self.w.close()
        self.parent.setup_done(cfg, start_user_gateway=start)
        if installed:
            self.parent.say("PQC Gate is set up. The config is %s" % cfg, "ok")
        else:
            self.parent.say("Config written. The pqcgate service isn't installed: install the pqcgate package to run it.", "warn")
