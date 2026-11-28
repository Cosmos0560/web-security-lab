"""A shell that runs nothing (PLAN.md D12).

`FakeShell.run` works out which commands a POSIX shell would run for a command line, records each
argv and answers with canned text. `FakeExecutor.run_argv` records exactly one argv and parses
nothing, which is what running a program without a shell does. Neither starts a process: there is
no code here that could.

What is modelled: `;`, `&`, `&&`, `||`, `|` and newline end a command; `( )` groups; `$( )` and
backticks are commands of their own, also inside double quotes, and run before the command that
contains them; quotes, backslashes and `#` comments. What is not: variables and `${...}`,
redirections (they stay in the argv), globbing, exit statuses (`&&` and `||` run both sides).

The splitting is done here, character by character, and `shlex` tokenizes each command. `shlex`
alone cannot do it: it gives a quoted `";"` and the operator `;` as the same token, drops
newlines, and does not know `$( )`.
"""

from __future__ import annotations

import shlex
from collections.abc import Sequence

Argv = tuple[str, ...]

MAX_LINE = 4096
MAX_DEPTH = 8
# What a substitution leaves behind in the command around it: its output is canned, so any text.
SUBSTITUTED = "SUBSTITUTED"
SYNTAX_ERROR = "sh: syntax error"
_SEPARATORS = frozenset(";\n|&")


class ShellSyntaxError(ValueError):
    """A line a shell would refuse as a whole (an open quote, an open substitution)."""


def parse(line: str) -> list[Argv]:
    """Every argv a shell would run for `line`, in the order it would start them."""
    if len(line) > MAX_LINE:
        raise ShellSyntaxError("line too long")
    found: list[Argv] = []
    _read(line, 0, None, 0, found)
    return found


def _tokenize(command: str, found: list[Argv]) -> None:
    lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""  # comments are already gone, and `a#b` is one word
    try:
        argv = tuple(lexer)
    except ValueError as error:
        raise ShellSyntaxError(str(error)) from error
    if argv:
        found.append(argv)


def _read(line: str, start: int, closer: str | None, depth: int, found: list[Argv]) -> int:
    """Read commands from `start` until `closer` (None: the end of the line) and return the index
    after it. Finished commands are appended to `found`."""
    if depth > MAX_DEPTH:
        raise ShellSyntaxError("substitutions nested too deeply")
    word: list[str] = []  # the text of the command being read
    quote = ""
    groups = 0
    index = start

    def end_command() -> None:
        _tokenize("".join(word), found)
        word.clear()

    while index < len(line):
        char = line[index]
        following = line[index + 1 : index + 2]
        if quote == "'":
            word.append(char)
            quote = "" if char == "'" else quote
        elif char == "\\":
            if following != "\n":  # a backslash before a newline joins the two lines
                word.append(char + following)
            index += 1
        elif char == "`" and closer == "`":
            break
        elif char == "`":
            index = _read(line, index + 1, "`", depth + 1, found)
            word.append(SUBSTITUTED)
            continue
        elif char == "$" and following == "(":
            index = _read(line, index + 2, ")", depth + 1, found)
            word.append(SUBSTITUTED)
            continue
        elif quote:
            word.append(char)
            quote = "" if char == '"' else quote
        elif char in "'\"":
            word.append(char)
            quote = char
        elif char == "#" and (not word or word[-1] in (" ", "\t")):
            newline = line.find("\n", index)
            index = len(line) if newline < 0 else newline
            continue
        elif char == "&" and (following == ">" or "".join(word[-1:]) in (">", "<")):
            word.append(char)  # `2>&1` and `&>` are redirections, not separators
        elif char in _SEPARATORS:
            end_command()
        elif char == "(":
            end_command()
            groups += 1
        elif char == ")" and groups:
            end_command()
            groups -= 1
        elif char == ")" and closer == ")":
            break
        elif char == ")":
            raise ShellSyntaxError("unexpected `)`")
        else:
            word.append(char)
        index += 1
    else:
        if closer is not None or quote or groups:
            raise ShellSyntaxError("unexpected end of line")
        end_command()
        return index
    if quote or groups:
        raise ShellSyntaxError("unexpected end of substitution")
    end_command()
    return index + 1


def _simulated(argv: Sequence[str]) -> str:
    if argv[0] == "ping":
        return f"simulated ping: one reply from {argv[-1]} (nothing was sent)"
    return f"simulated {argv[0]}: nothing was run"


class FakeShell:
    """Stands where a vulnerable app would call a shell."""

    def __init__(self) -> None:
        self.record: list[Argv] = []

    def run(self, line: str) -> str:
        """Record the commands a shell would run for `line`; return their canned output."""
        try:
            commands = parse(line)
        except ShellSyntaxError:
            return SYNTAX_ERROR  # a real shell runs nothing of a line it cannot read
        self.record.extend(commands)
        return "\n".join(_simulated(argv) for argv in commands)


class FakeExecutor:
    """Stands where a fixed app would start one program with a list of arguments."""

    def __init__(self) -> None:
        self.record: list[Argv] = []

    def run_argv(self, argv: Sequence[str]) -> str:
        self.record.append(tuple(argv))
        return _simulated(argv)
