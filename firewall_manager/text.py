import re

# iptables quotes a whole field, so a quote anywhere else makes a line ambiguous.
COMPLETE_LINE = re.compile(r'''[^"]*(?:(?<= )"(?:[^"\\]|\\.)*"(?![^ ])[^"]*)*''')


def split_lines(output):
    """Split only at "\\n". splitlines() also breaks at characters a comment can have."""
    return output.removesuffix("\n").split("\n")


def has_broken_line(lines):
    """True if a quoted text, such as a comment, continues on the next line."""
    return any(
        not COMPLETE_LINE.fullmatch(line) for line in lines if not line.startswith("#")
    )


def printable(text):
    """Replace characters that could add lines or control the terminal."""
    return "".join(char if char.isprintable() else "?" for char in text)
