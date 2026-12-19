import os

PRIVATE_DIR = 0o700
PRIVATE_FILE = 0o600


def ensure_private_dir(path):
    path.mkdir(mode=PRIVATE_DIR, exist_ok=True)

    if path.is_symlink():
        raise OSError(f"{path} is a symbolic link")

    path.chmod(PRIVATE_DIR)


def create_private_file(path, content):
    """Write a new file, never replacing one. Leaves nothing behind on failure."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, PRIVATE_FILE)

    try:
        with open(fd, "w") as file:
            file.write(content)
            file.flush()
            os.fsync(file.fileno())
    except OSError:
        path.unlink()
        raise


def append_private_line(path, line):
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW
    fd = os.open(path, flags, PRIVATE_FILE)

    with open(fd, "a") as file:
        os.fchmod(file.fileno(), PRIVATE_FILE)
        file.write(line + "\n")
