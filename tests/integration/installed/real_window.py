"""Open the real window, press its button and print every text of every screen."""

import json
import time

from gi.repository import GLib, Gtk

from firewall_manager import window as module


def settle(done, limit):
    context = GLib.MainContext.default()
    end = time.monotonic() + limit
    while time.monotonic() < end and not done():
        if not context.iteration(False):
            time.sleep(0.005)


def texts(widget):
    if not widget.get_mapped():
        return
    if isinstance(widget, Gtk.Label):
        yield widget.get_text()
    child = widget.get_first_child()
    while child:
        yield from texts(child)
        child = child.get_next_sibling()


app = module.App()
app.register()
app.activate()
window = app.get_active_window()
settle(lambda: False, 1)
window.get_focus().emit("clicked")
settle(lambda: not window.reading, 60)
found = []
for number in range(len(module.SCREENS)):
    window.activate_action("win.screen", GLib.Variant("i", number))
    settle(lambda: False, 1)
    found.append(list(texts(window)))
print(json.dumps(found))
