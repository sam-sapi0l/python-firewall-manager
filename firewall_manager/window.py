"""The desktop app. It only shows the state, and does not run as root.

Start it with: python3 -m firewall_manager.window
"""

import os
import platform
import sys
import time

INSTALL = {
    "debian": "sudo apt install python3-gi gir1.2-adw-1 pkexec",
    "fedora": "sudo dnf install python3-gobject libadwaita polkit",
    "arch": "sudo pacman -S python-gobject libadwaita polkit",
}


def how_to_install():
    """The command for this distribution, or for the one it is based on."""
    try:
        system = platform.freedesktop_os_release()
    except OSError:
        system = {}

    for name in [system.get("ID", ""), *system.get("ID_LIKE", "").split()]:
        if name in INSTALL:
            return f"Install them with: {INSTALL[name]}"

    return "Install them, and PyGObject, with the package manager of your system."


try:
    import gi

    gi.require_version("Adw", "1")
    gi.require_version("Gtk", "4.0")
except (ImportError, ValueError):
    sys.exit(f"The desktop app needs GTK 4 and libadwaita. {how_to_install()}")

from gi.repository import Adw, Gio, GLib, Gtk

if (Gtk.MAJOR_VERSION, Gtk.MINOR_VERSION) < (4, 14) or Adw.MINOR_VERSION < 4:
    sys.exit(
        "The desktop app needs GTK 4.14 and libadwaita 1.4, or newer. This system has "
        f"GTK {Gtk.MAJOR_VERSION}.{Gtk.MINOR_VERSION} and libadwaita 1.{Adw.MINOR_VERSION}."
    )

from firewall_manager import client, view
from firewall_manager.programs import StatusError

APP_ID = "io.github.sam_sapi0l.FirewallManager"
SCREENS = (
    ("Overview", "security-high-symbolic", view.overview),
    ("Ports", "network-server-symbolic", view.ports),
    ("Banned addresses", "action-unavailable-symbolic", view.banned),
)
SHORTCUTS = {
    "win.refresh": ("F5", "<Control>r"),
    "window.close": ("<Control>w", "<Control>q"),
    **{f"win.screen({n})": (f"<Alt>{n + 1}",) for n in range(len(SCREENS))},
}


def ask_helper(answer):
    """Start the helper and call answer(code, output, errors) when it ends."""

    def finished(process, result):
        try:
            _, output, errors = process.communicate_utf8_finish(result)
        except GLib.Error as error:
            answer(-1, "", error.message)
            return

        code = process.get_exit_status() if process.get_if_exited() else -1
        answer(code, output, errors)

    flags = Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_PIPE

    try:
        process = Gio.Subprocess.new(client.COMMAND, flags)
    except GLib.Error as error:
        answer(-1, "", error.message)
        return

    process.communicate_utf8_async(None, None, finished)


class Window(Adw.ApplicationWindow):
    def __init__(self, application, ask=ask_helper):
        super().__init__(application=application, title="Firewall Manager")
        self.set_default_size(680, 640)
        self.set_size_request(340, 320)
        self.ask = ask
        self.reading = False

        self.stack = Adw.ViewStack()

        for title, icon, _ in SCREENS:
            page = self.stack.add_titled(Adw.Bin(), title, title)
            page.set_icon_name(icon)

        self.refresh = Gtk.Button(
            icon_name="view-refresh-symbolic",
            tooltip_text="Refresh",
            action_name="win.refresh",
        )
        self.switcher = Adw.ViewSwitcher(
            stack=self.stack, policy=Adw.ViewSwitcherPolicy.WIDE
        )
        self.header = Adw.HeaderBar(title_widget=self.switcher)
        self.header.pack_start(self.refresh)
        self.narrow_switcher = Adw.ViewSwitcherBar(stack=self.stack)
        self.read_at = Gtk.Label(margin_top=6, margin_bottom=6, visible=False)
        self.read_at.add_css_class("caption")
        self.body = Adw.Bin()

        toolbar = Adw.ToolbarView(content=self.body)
        toolbar.add_top_bar(self.header)
        toolbar.add_bottom_bar(self.read_at)
        toolbar.add_bottom_bar(self.narrow_switcher)
        self.set_content(toolbar)

        narrow = Adw.Breakpoint.new(Adw.BreakpointCondition.parse("max-width: 600sp"))
        narrow.connect("apply", self._set_narrow, True)
        narrow.connect("unapply", self._set_narrow, False)
        self.add_breakpoint(narrow)
        self.narrow = False

        refresh = Gio.SimpleAction.new("refresh")
        refresh.connect("activate", lambda *_: self.read())
        screen = Gio.SimpleAction.new("screen", GLib.VariantType.new("i"))
        screen.connect("activate", self._show_screen)
        self.add_action(refresh)
        self.add_action(screen)

        self._show_start(
            "Reading the firewall needs an administrator password. Nothing is changed."
        )

    def read(self):
        """Ask for the state. What was shown before may be old, so it is removed."""
        if self.reading:
            return

        self.reading = True
        self.refresh.set_sensitive(False)
        spinner = Gtk.Spinner(spinning=True, width_request=32, height_request=32)
        spinner.set_halign(Gtk.Align.CENTER)
        self._show_message("Reading the firewall state…", "", spinner)
        self.ask(self._answered)

    def _answered(self, code, output, errors):
        read_at = time.strftime("%Y-%m-%d %H:%M:%S")
        self.reading = False
        self.refresh.set_sensitive(True)

        try:
            system = client.parse_answer(code, output, errors)
        except StatusError as error:
            self._show_start(str(error), "The state could not be read", "Try again")
            return

        warnings = [notice.title for notice in view.overview(system).notices]

        for (title, _, show), page in zip(SCREENS, self.stack.get_pages(), strict=True):
            page.get_child().set_child(build_screen(show(system), title))

        self.read_at.set_label(f"Read at {read_at}")
        self.body.set_child(self.stack)
        self._update_switchers()
        self._announce(". ".join(["Firewall state updated", *warnings]))

    def _show_start(
        self, text, title="See your firewall", button="Read firewall state"
    ):
        start = Gtk.Button(
            label=button, action_name="win.refresh", halign=Gtk.Align.CENTER
        )
        start.add_css_class("pill")
        start.add_css_class("suggested-action")
        self._show_message(title, text, start)
        start.grab_focus()

    def _show_message(self, title, text, child):
        self.body.set_child(status_page(title, text, child))
        self._update_switchers()
        self._announce(f"{title}. {text}" if text else title)

    def _show_screen(self, _, number):
        if self._has_state() and 0 <= number.get_int32() < len(SCREENS):
            self.stack.set_visible_child_name(SCREENS[number.get_int32()][0])

    def _has_state(self):
        return self.body.get_child() is self.stack

    def _set_narrow(self, _, narrow):
        self.narrow = narrow
        self._update_switchers()

    def _update_switchers(self):
        """The screens can be chosen only when there is something to show."""
        wide = self._has_state() and not self.narrow
        self.header.set_title_widget(self.switcher if wide else None)
        self.read_at.set_visible(self._has_state())
        self.narrow_switcher.set_reveal(self._has_state() and self.narrow)

    def _announce(self, text):
        """Tell screen readers what changed, since the focus does not move there."""
        # Without an accessibility service there is no context, or a substitute that
        # crashes here.
        context = self.get_at_context()

        if context and context.__gtype__.name != "GtkTestATContext":
            self.announce(text, Gtk.AccessibleAnnouncementPriority.MEDIUM)


def build_screen(screen, name):
    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)

    for notice in screen.notices:
        # The text can include names from the system, so it is never markup.
        title = f"{notice.title}. {notice.text}"
        box.append(Adw.Banner(title=title, use_markup=False, revealed=True))

    if screen.empty:
        box.append(_empty(screen.empty))
        return box

    page = Adw.PreferencesPage(title=name, vexpand=True)

    for group in screen.groups:
        page.add(_group(group))

    box.append(page)
    return box


def status_page(title, text, child=None):
    """The status page always reads markup, so the text is escaped."""
    return Adw.StatusPage(
        title=GLib.markup_escape_text(title),
        description=GLib.markup_escape_text(text),
        child=child,
        vexpand=True,
    )


def _empty(empty):
    if not empty.command:
        return status_page(empty.title, empty.text)

    button = Gtk.Button(label="Copy command", halign=Gtk.Align.CENTER)
    button.add_css_class("pill")
    button.connect("clicked", _copy, empty.command)
    return status_page(empty.title, empty.text, button)


def _copy(button, command):
    button.get_clipboard().set(command)
    button.set_label("Copied")


def _group(group):
    widget = Adw.PreferencesGroup(
        title=GLib.markup_escape_text(group.title),
        description=GLib.markup_escape_text(group.description),
    )

    for row in group.rows:
        widget.add(_row(row))

    return widget


def _row(row):
    widget = Adw.ActionRow(use_markup=False, title=row.title, subtitle=row.subtitle)

    if row.label:
        label = Gtk.Label(label=row.label)

        if row.style:
            label.add_css_class(row.style)

        widget.add_suffix(label)

    # Screen readers announce only the title of a row, so the rest is added to its name.
    name = ", ".join(text for text in (row.title, row.label, row.subtitle) if text)
    widget.reset_relation(Gtk.AccessibleRelation.LABELLED_BY)
    widget.reset_relation(Gtk.AccessibleRelation.DESCRIBED_BY)
    widget.update_property([Gtk.AccessibleProperty.LABEL], [name])
    return widget


class App(Adw.Application):
    def __init__(self, ask=ask_helper):
        super().__init__(application_id=APP_ID)
        self.ask = ask

        for action, keys in SHORTCUTS.items():
            self.set_accels_for_action(action, keys)

    def do_activate(self):
        window = self.get_active_window() or Window(self, self.ask)
        window.present()


def main():
    if os.geteuid() == 0:
        print("Do not run the desktop app as root. It asks for permission when needed.")
        return 1

    return App().run(sys.argv[:1])


if __name__ == "__main__":
    sys.exit(main())
