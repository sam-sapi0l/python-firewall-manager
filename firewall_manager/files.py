import os
import stat

PRIVATE_DIR = 0o700
PRIVATE_FILE = 0o600
MAX_SIZE = 10 * 1024 * 1024


def ensure_private_dir(path):
    path.mkdir(mode=PRIVATE_DIR, exist_ok=True)

    # Check and change the same open directory, so it cannot be swapped in between.
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)

    try:
        if os.fstat(fd).st_uid != os.getuid():
            raise OSError(f"{path} belongs to another user")

        os.fchmod(fd, PRIVATE_DIR)
    finally:
        os.close(fd)


def open_own_file(path, flags):
    """Open a plain file of the current user, never through a link."""
    # O_NONBLOCK: opening a named pipe must not wait for the other side.
    flags |= os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(path, flags, PRIVATE_FILE)
    info = os.fstat(fd)

    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        problem = "is not a plain file"
    elif info.st_uid != os.getuid():
        problem = "belongs to another user"
    else:
        return fd

    os.close(fd)
    raise OSError(f"{path} {problem}")


def create_private_file(path, content):
    """Write a new file, never replacing one. Leaves nothing behind on failure."""
    if len(content.encode()) > MAX_SIZE:
        raise OSError("the rules are too large to be restored later")

    # Write under another name, so the final one only appears when complete.
    partial = path.with_name(f".{path.name}.partial")
    fd = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL, PRIVATE_FILE)

    try:
        with open(fd, "w") as file:
            file.write(content)
            file.flush()
            os.fsync(file.fileno())

        # Unlike a rename, a link fails if the name is taken.
        os.link(partial, path)
    finally:
        partial.unlink()


def read_private_file(path):
    with open(open_own_file(path, os.O_RDONLY)) as file:
        info = os.fstat(file.fileno())

        if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise OSError(f"{path} can be changed by other users")

        if info.st_size > MAX_SIZE:
            raise OSError(f"{path} is too large")

        return file.read()


def append_private_line(path, line):
    fd = open_own_file(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT)

    with open(fd, "a") as file:
        os.fchmod(file.fileno(), PRIVATE_FILE)
        file.write(line + "\n")
