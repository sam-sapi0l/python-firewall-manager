import re


def read_number(prompt):
    """Ask for a number made of plain digits. Raises ValueError for anything else."""
    text = input(prompt).strip()

    if not re.fullmatch(r"[0-9]{1,9}", text):
        raise ValueError("not a number")

    return int(text)
