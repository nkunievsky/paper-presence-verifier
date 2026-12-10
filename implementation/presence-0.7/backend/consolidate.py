"""Expand literal project-local TeX inputs in the registered source snapshot."""
import io
import hashlib
from pathlib import PurePosixPath
import re

from build import MAX_TOTAL

SOURCE_POLICY = "consolidated-latex-utf8-sha256-v1"


def source_descriptor(salt, content):
    if len(salt) != 32:
        raise ValueError("Invalid source opening salt")
    content.decode("utf-8")
    return {"policy": SOURCE_POLICY, "commitment": hashlib.sha256(salt + content).hexdigest()}


# Tokenize control symbols too, so escaped percent signs and doubled backslashes
# cannot turn a printed example into a file read. Keep source bytes verbatim.
TOKEN = re.compile(rb"%[^\r\n]*|\\(?:[a-zA-Z@]+|.)", re.S)
LITERAL_ENV = re.compile(rb"\{(verbatim\*?|Verbatim\*?|lstlisting|minted|comment|filecontents\*?)\}")
INPUT_NAME = re.compile(rb"\s*(?:\{([^{}\\%\r\n]+)\}|([\w./-]+)(?=\s|$))")
LINE_END = re.compile(rb"[ \t]*(?:\r?\n|\r)")


class UnsupportedInput(ValueError):
    pass


def consolidate(files, entry):
    output = io.BytesIO()
    inputs = 0

    def append(data):
        if output.tell() + len(data) > MAX_TOTAL:
            raise UnsupportedInput("Expanded LaTeX exceeds the source size limit")
        output.write(data)

    def expand(name, ancestors):
        nonlocal inputs
        inputs += 1
        if inputs > 10000:
            raise UnsupportedInput("Expanded manuscript exceeds 10,000 input calls")
        if name in ancestors or len(ancestors) >= 100:
            raise UnsupportedInput("Cyclic or excessively nested LaTeX inputs")
        data = files[name]
        start = pos = 0
        while match := TOKEN.search(data, pos):
            command = match[0]
            pos = match.end()
            if command == rb"\verb":
                pos += data[pos:pos+1] == b"*"
                delimiter = data[pos:pos+1]
                end = data.find(delimiter, pos + 1) if delimiter else -1
                if end < 0:
                    raise UnsupportedInput("Unterminated inline verbatim")
                pos = end + 1
            elif command == rb"\begin" and (env := LITERAL_ENV.match(data, pos)):
                marker = rb"\end{" + env[1] + b"}"
                end = data.find(marker, env.end())
                if end < 0:
                    raise UnsupportedInput("Unterminated literal environment")
                pos = end + len(marker)
            elif command in (rb"\include", rb"\subfile", rb"\import", rb"\subimport",
                             rb"\endinput", rb"\catcode"):
                raise UnsupportedInput("Consolidation currently supports literal project-local \\input commands")
            elif command == rb"\input":
                arg = INPUT_NAME.match(data, pos)
                if arg is None:
                    raise UnsupportedInput("Computed input paths cannot be consolidated")
                try:
                    path = PurePosixPath((arg[1] or arg[2]).strip().decode("utf-8"))
                except UnicodeDecodeError as error:
                    raise UnsupportedInput("Input paths must use UTF-8") from error
                if path.is_absolute() or ".." in path.parts or not path.name:
                    raise UnsupportedInput("Input path is outside the project snapshot")
                child = path.as_posix()
                if child not in files:
                    child += ".tex"
                if child not in files or not child.lower().endswith(".tex"):
                    raise UnsupportedInput(f"Missing project TeX input: {path}")
                append(data[start:match.start()])
                expand(child, (*ancestors, name))
                # A TeX input has its own end-of-line even if its last line on
                # disk lacks one. End a trailing comment before resuming the parent.
                if files[child] and not files[child].endswith((b"\r", b"\n")):
                    append(b"\n")
                if files[child] and LINE_END.match(data, arg.end()):
                    # After the braced argument TeX resumes the parent in
                    # mid-line state. Its end-of-line contributes a space.
                    append(rb"\space%" if arg[1] else b"%")
                start = pos = arg.end()
        append(data[start:])

    expand(entry, ())
    return output.getvalue()
