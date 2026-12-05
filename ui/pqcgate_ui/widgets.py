"""Small row builders on top of libadwaita, written for libadwaita 1.1
(Ubuntu 22.04) and up. Newer widgets (EntryRow, MessageDialog) are used when
the installed libadwaita has them."""

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, GLib, Gtk  # noqa: E402

CENTER = Gtk.Align.CENTER


def esc(s):
    """Row titles and subtitles are Pango markup: escape what we didn't write."""
    return GLib.markup_escape_text("" if s is None else str(s))


def action_row(title, subtitle="", activatable=False):
    r = Adw.ActionRow(title=esc(title))
    if subtitle:
        r.set_subtitle(esc(subtitle))
    r.set_activatable(activatable)
    return r


def entry_row(title, text="", hint=""):
    """(row, editable). The editable has get_text/set_text and "changed"."""
    if hasattr(Adw, "EntryRow"):
        r = Adw.EntryRow(title=esc(title))
        r.set_text(text or "")
        return r, r
    r = Adw.ActionRow(title=esc(title))
    e = Gtk.Entry(text=text or "", placeholder_text=hint, valign=CENTER, hexpand=True)
    e.set_width_chars(28)
    r.add_suffix(e)
    r.set_activatable_widget(e)
    return r, e


def switch_row(title, subtitle=""):
    r = action_row(title, subtitle)
    s = Gtk.Switch(valign=CENTER)
    r.add_suffix(s)
    r.set_activatable_widget(s)
    return r, s


def spin_row(title, lo, hi, step, subtitle=""):
    r = action_row(title, subtitle)
    s = Gtk.SpinButton.new_with_range(lo, hi, step)
    s.set_valign(CENTER)
    r.add_suffix(s)
    return r, s


def combo_row(title, items, subtitle=""):
    r = Adw.ComboRow(title=esc(title))
    if subtitle:
        r.set_subtitle(esc(subtitle))
    r.set_model(Gtk.StringList.new(list(items)))
    return r


def radio_rows(group, choices, on_change=None):
    """choices: [(key, title, subtitle)]. Returns {key: CheckButton}."""
    first = None
    out = {}
    for key, title, sub in choices:
        r = action_row(title, sub, activatable=True)
        cb = Gtk.CheckButton(valign=CENTER)
        if first is None:
            first = cb
        else:
            cb.set_group(first)
        r.add_prefix(cb)
        r.set_activatable_widget(cb)
        cb.row = r
        if on_change:
            cb.connect("toggled", lambda b, k=key: b.get_active() and on_change(k))
        group.add(r)
        out[key] = cb
    return out


def icon_button(icon, tooltip, cb, *args):
    b = Gtk.Button(icon_name=icon, valign=CENTER, tooltip_text=tooltip)
    b.add_css_class("flat")
    b.connect("clicked", lambda *_: cb(*args))
    return b


def label(text="", css=(), xalign=0.0, wrap=False, selectable=False):
    lb = Gtk.Label(label=text, xalign=xalign)
    lb.set_wrap(wrap)
    lb.set_selectable(selectable)
    for c in css:
        lb.add_css_class(c)
    return lb


def clear_group(group, rows):
    for r in rows:
        group.remove(r)
    rows.clear()


def ask(parent, heading, body, yes, cb, destructive=True):
    """A yes/cancel question. Returns answer(bool), which answers it as if
    clicked (the self-test uses it)."""
    if hasattr(Adw, "MessageDialog"):
        d = Adw.MessageDialog(transient_for=parent, heading=heading, body=body)
        d.add_response("cancel", "_Cancel")
        d.add_response("yes", yes)
        d.set_response_appearance("yes", Adw.ResponseAppearance.DESTRUCTIVE if destructive else Adw.ResponseAppearance.SUGGESTED)
        d.set_default_response("cancel")
        d.set_close_response("cancel")
        d.connect("response", lambda _d, r: cb(r == "yes"))
        d.present()
        return d, lambda ok: d.response("yes" if ok else "cancel")
    d = Gtk.MessageDialog(transient_for=parent, modal=True, message_type=Gtk.MessageType.QUESTION,
                          buttons=Gtk.ButtonsType.NONE, text=heading, secondary_text=body)
    d.add_button("_Cancel", Gtk.ResponseType.CANCEL)
    b = d.add_button(yes, Gtk.ResponseType.ACCEPT)
    b.add_css_class("destructive-action" if destructive else "suggested-action")

    def resp(dd, r):
        dd.destroy()
        cb(r == Gtk.ResponseType.ACCEPT)
    d.connect("response", resp)
    d.present()
    return d, lambda ok: d.response(Gtk.ResponseType.ACCEPT if ok else Gtk.ResponseType.CANCEL)


def tell(parent, heading, body):
    """An error or notice too long for a toast (pqcgate check output)."""
    if hasattr(Adw, "MessageDialog"):
        d = Adw.MessageDialog(transient_for=parent, heading=heading, body=body)
        d.add_response("ok", "_OK")
        d.present()
        return d
    d = Gtk.MessageDialog(transient_for=parent, modal=True, message_type=Gtk.MessageType.ERROR,
                          buttons=Gtk.ButtonsType.OK, text=heading, secondary_text=body)
    d.connect("response", lambda dd, _r: dd.destroy())
    d.present()
    return d


def choose_file(parent, title, cb):
    """Pick an existing file; cb(path) only when one was picked."""
    if hasattr(Gtk, "FileDialog"):  # GTK 4.10+
        fd = Gtk.FileDialog(title=title)

        def done(dlg, res):
            try:
                f = dlg.open_finish(res)
            except GLib.Error:
                return
            if f and f.get_path():
                cb(f.get_path())
        fd.open(parent, None, done)
        return
    fc = Gtk.FileChooserNative.new(title, parent, Gtk.FileChooserAction.OPEN, "_Open", "_Cancel")

    def resp(d, r):
        if r == Gtk.ResponseType.ACCEPT and d.get_file() and d.get_file().get_path():
            cb(d.get_file().get_path())
        d.destroy()
    fc.connect("response", resp)
    fc.show()
    parent._pqc_chooser = fc  # keep a reference while it is open
