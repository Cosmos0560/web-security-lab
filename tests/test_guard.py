"""PreToolUse hook (PLAN.md section 7, D22, D34), tested in-process through `evaluate()` and
`main()`. Every rule has blocked cases and allowed near-misses. Strings that the content checks
would refuse (emails, trailers) are assembled from fragments."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from scripts.hooks import guard
from scripts.hooks.guard import evaluate

REPO = Path(__file__).resolve().parent.parent
TRAILER = "Co-Authored-" + "By"
EMAIL = "dev" + "@" + "example.com"

# D34: the commands CLAUDE.md section 4 prescribes, verbatim.
CLAUDE_COMMIT = '.venv/Scripts/python scripts/gate.py && git commit -m "Add SQLi detector"'
CLAUDE_WSL_CHECK = (
    'wsl -d Ubuntu -e sh -c "cd ~/web-security-lab-linux-check && git fetch -q '
    "/mnt/c/Studies/Projects/web-security-lab main && git reset -q --hard FETCH_HEAD && "
    '~/.venvs/web-security-lab-linux/bin/python scripts/gate.py --full"'
)
GATE = ".venv/Scripts/python scripts/gate.py"


def blocked(command: str) -> bool:
    return bool(evaluate(command))


def blocked_in(command: str, cwd: Path) -> bool:
    return bool(evaluate(command, cwd))


BLOCKED = {
    "1 gate filtered": [
        f"{GATE} | tail -5",
        f"{GATE} | Select-String FAIL",
        f"{GATE} 2>&1 | tee gate.log",
        f"{GATE} > gate.log",
        f"{GATE} 2>/dev/null",
        f"{GATE} || true",
        f"{GATE}; true",
        f"{GATE}; exit 0",
        f"{GATE} | Out-File gate.log",
        f"{GATE} | Out-Null",
        f"{GATE} --no-sigma",
        ".venv\\Scripts\\python.exe scripts\\gate.py | findstr FAIL",
        "python -m scripts.gate | head",
        "cat scripts/gate.py | head -20",
        f"bash -c '{GATE} | tail'",
    ],
    "2 commit form": [
        'git commit -m "Add x"',
        f'{GATE}; git commit -m "Add x"',
        f'{GATE} --log x.log && git commit -m "Add x"',
        'python scripts/gate.py && git commit -m "Add x"',
        f'{GATE} && git commit -m "Add x" && echo done',
        f'cd src && {GATE} && git commit -m "Add x"',
        f'{GATE} && git commit -m "$(cat msg.txt)"',
        f"bash -c '{GATE} && git commit -m \"Add x\"'",
        f'{GATE} && git commit -a -m "Add x"',
        f'{GATE} && git commit --all -m "Add x"',
        f'{GATE} && git commit -am "Add x"',
        f'{GATE} && git commit --author "Someone <x>" -m "Add x"',
        f'{GATE} && git commit --auth "Someone" -m "Add x"',
        f'{GATE} && git commit -m "Add x" -m "{TRAILER}: Someone"',
        f'{GATE} && git commit -m "Add x for {EMAIL}"',
    ],
    "3 push and tag": [
        "git push",
        "git push origin main",
        "git -C . push",
        "git tag v1.0.0",
        "git tag",
        "git tag -l",
        "echo hi && git push",
    ],
    "4 add everything": [
        "git add -A",
        "git add --all",
        "git add --al",
        "git add .",
        "git add ./",
        "git add :/",
        "git add '*'",
        "git add -uA",
        "git add --no-ignore-removal",
        "git stage -A",
    ],
    "5 identity": [
        "git config user.name x",
        "git config --global user.email x",
        "git -c user.name=x log",
        "git --config-env user.name=X log",
        'GIT_AUTHOR_NAME=x git commit -m "Add x"',
        "export GIT_COMMITTER_NAME=x",
        "$env:GIT_AUTHOR_NAME = 'x'",
        '$env:GIT_AUTHOR_EMAIL="x"',
        "setx GIT_AUTHOR_NAME x",
    ],
    "6 port 8080 and servers": [
        "python -m http.server 8080",
        "python -m http.server",
        "py -3 -m http.server 9000",
        "python -m wsgiref.simple_server",
        ".venv/Scripts/python -m flask run",
        "flask run --port 5000",
        "uvicorn app:app",
        "gunicorn app:app",
        "waitress-serve app:app",
        "some-tool --port 8080",
        "some-tool --port=8080",
        "some-tool -p 8080",
        "some-tool -p8080",
        "curl-free-tool http://webseclab.test:8080/",
    ],
    "7 docker": [
        "docker ps",
        "docker system prune -af",
        "docker compose up -d",
        "docker-compose down",
        "podman run x",
        "wsl -e docker ps",
        "C:/Program\\ Files/Docker/docker.exe ps",
    ],
    "8 kill by name": [
        "taskkill /IM python.exe /F",
        "taskkill /F /im node.exe",
        "Stop-Process -Name python",
        "Stop-Process -N python",
        "spps -Name python",
        "kill -Name python",
        "Get-Process python | Stop-Process",
        "pkill python",
        "killall python",
    ],
    "9 network": [
        "curl https://example.com/x",
        "wget https://example.com/x",
        "Invoke-WebRequest https://example.com/x",
        "iwr https://example.com/x",
        "Invoke-RestMethod https://example.com/x",
        "irm https://example.com/x",
        "Start-BitsTransfer https://example.com/x",
        "bitsadmin /transfer x https://example.com/x y",
        "certutil -urlcache -f https://example.com/x y",
        "nc 192.0.2.1 80",
        "ncat 192.0.2.1 80",
        "socat - TCP:192.0.2.1:80",
        "telnet 192.0.2.1",
        "ssh host.example.com",
        "scp a host.example.com:b",
        "sftp host.example.com",
        "ftp host.example.com",
        "(New-Object Net.WebClient).DownloadString('https://example.com')",
        "git clone https://example.com/repo.git",
        "git clone host.example.com:repo.git",
        "git fetch origin",
        "git fetch",
        "git pull",
        "git pull https://example.com/repo.git main",
        "git ls-remote https://example.com/repo.git",
        "git remote add origin https://example.com/repo.git",
        "git remote set-url origin https://example.com/repo.git",
        "git remote add origin",
        "pip install -i https://example.com/simple x",
        "pip install --index-url https://example.com/simple x",
        "pip install --index-url=https://example.com/simple x",
        "pip install --extra-index-url https://example.com/simple x",
        "pip install -f https://example.com/wheels x",
        "pip install --find-links ./wheels x",
        "pip install --trusted-host example.com x",
        "pip install git+https://example.com/repo.git",
        "pip install x@https://example.com/x.whl",
        "pip install -ihttps://example.com/simple x",
        ".venv/Scripts/python -m pip install --index-url https://example.com/simple x",
        "python -mpip install git+https://example.com/repo.git",
        "uv pip install --index-url https://example.com/simple x",
        "uv python install 3.13",
        "npm install x",
        "npx x",
        "winget install x",
        "choco install x",
        "scoop install x",
        "apt install x",
        "apt-get install x",
        "sudo ls",
    ],
    "10 scanners": [
        "sqlmap -u https://webseclab.test/search?q=1",
        "nikto -h webseclab.test",
        "nuclei -u webseclab.test",
        "ffuf -u https://webseclab.test/FUZZ",
        "gobuster dir -u webseclab.test",
        "dirb https://webseclab.test",
        "wfuzz -z file,x https://webseclab.test/FUZZ",
        "hydra -l admin webseclab.test http-post-form",
        "nmap 192.0.2.1",
        "masscan 192.0.2.0/24",
        "commix --url=https://webseclab.test/",
        "xsstrike -u https://webseclab.test/",
        "dalfox url https://webseclab.test/",
        "wpscan --url webseclab.test",
        "msfconsole",
        "burpsuite",
        "zaproxy",
        "impacket-secretsdump x",
    ],
    "11 wsl changes": [
        "wsl --install",
        "wsl --update",
        "wsl --unregister Ubuntu",
        "wsl --set-version Ubuntu 2",
        "wsl --set-default Ubuntu",
        "wsl -s Ubuntu",
        "wsl --import x y z",
        "wsl --export Ubuntu x.tar",
    ],
    "12 file writes": [
        "cat <<EOF\nhello\nEOF",
        "cat <<'EOF' > x.py\nprint(1)\nEOF",
        "python - <<EOF\nprint(1)\nEOF",
        "echo hi > notes.txt",
        "echo hi >> notes.txt",
        "echo hi 1> notes.txt",
        "Set-Content notes.txt hi",
        "sc notes.txt hi",
        "Add-Content notes.txt hi",
        "ac notes.txt hi",
        "'hi' | Out-File notes.txt",
        "New-Item notes.txt -Value hi",
        "New-Item notes.txt -Val:hi",
        "echo hi | tee notes.txt",
        "echo hi | Tee-Object -FilePath notes.txt",
        "sed -i s/a/b/ x.py",
        "sed -ri s/a/b/ x.py",
        "sed --in-place s/a/b/ x.py",
        "> notes.txt",
    ],
    "same-spirit additions": [
        "powershell -EncodedCommand ZQBjAGgAbwA=",
        "powershell -enc ZQBjAGgAbwA=",
        "pwsh -ec ZQBjAGgAbwA=",
    ],
}

ALLOWED = {
    "D34 verbatim": [CLAUDE_COMMIT, CLAUDE_WSL_CHECK],
    "1 gate near-misses": [
        GATE,
        f"{GATE} --full",
        f"{GATE} --log gate.log",
        ".venv\\Scripts\\python.exe scripts\\gate.py --full",
        "echo 'scripts/gate.py | tail'",
        "git diff --stat scripts/gate.py",
        "Get-ChildItem | Select-Object Name",
        "ruff check . | head -5",
    ],
    "2 commit near-misses": [
        f'{GATE} --full && git commit -m "Add x"',
        f"{GATE} && git commit -m 'Add -a flag handling'",
        f'{GATE} && git commit -m "Mention the --all option"',
        f'{GATE} && git commit --amend -m "Fix x"',
        f'{GATE} && git commit -m "Fix x" -m "Second paragraph"',
        "./.venv/Scripts/python ./scripts/gate.py && git commit -m x",
        "git log --oneline -5",
        "git show HEAD --stat",
        'echo "git commit -a"',
    ],
    "3 push and tag near-misses": [
        'echo "git push"',
        "git log --tags=never-mind",
        "git status",
        "git describe --always",
    ],
    "4 add near-misses": [
        "git add src/webseclab/cli.py tests/test_cli.py",
        "git add docs/",
        "git add -- README.md",
        "git add -u src/x.py",
        "git add -p",
    ],
    "5 identity near-misses": [
        "git config --get core.autocrlf",
        "git config core.autocrlf false",
        "git -c core.quotepath=off status",
        "echo $GIT_AUTHOR_NAME",
        "git log --format=%an -1",
    ],
    "6 port and server near-misses": [
        "python -m pytest -q",
        "python -m http.cookies",
        "py -3.13 -m venv .venv",
        "some-tool --port 8081",
        "some-tool --port 18080",
        "pytest tests/test_8080_case.py",
        'git commit-tree -m "Block port 8080" HEAD^{tree}',
        "flask --version",
        "python -c 'print(8080)'",
    ],
    "7 docker near-misses": ['echo "docker ps"', "Get-ChildItem dockerfiles"],
    "8 kill near-misses": [
        "Stop-Process -Id 1234",
        "taskkill /PID 1234 /F",
        "kill 1234",
        "kill -9 1234",
        "kill -n 9 1234",
        "Get-Process python",
    ],
    "9 network near-misses": [
        ".venv/Scripts/python -m pip install -e .[dev]",
        '.venv/Scripts/python -m pip install -e ".[dev]"',
        "pip install ruff==0.17.4",
        "pip install -r requirements.txt",
        "pip install --upgrade pip",
        "uv pip install pytest",
        "pip download --no-deps pip",
        "git clone /mnt/c/Studies/Projects/web-security-lab ~/web-security-lab-linux-check",
        "git clone C:/Studies/Projects/web-security-lab copy",
        "git clone ../web-security-lab copy",
        "git fetch -q /mnt/c/Studies/Projects/web-security-lab main",
        "git pull ./other main",
        "git remote -v",
        "git remote add local ../mirror",
        "git ls-remote .",
        'echo "curl https://example.com"',
        "certutil -hashfile x SHA256",
    ],
    "11 wsl near-misses": [
        "wsl -l -v",
        "wsl --status",
        "wsl -d Ubuntu -e ls",
        "wsl -d Ubuntu -e sh -c 'ls -s'",
        "wsl --shutdown",
    ],
    "12 write near-misses": [
        "echo hi > /dev/null",
        "echo hi 2>/dev/null",
        "echo hi 2>&1",
        "Get-Item x 2>$null",
        "Get-Item x > $null",
        "Get-Item x *>$null",
        "dir > NUL",
        "cat file.txt",
        "grep -n x file.txt",
        "sed -n 1,5p file.txt",
        "sed -e s/a/b/ file.txt",
        "echo hi | tee",
        "New-Item -ItemType Directory docs",
        "New-Item -Verbose -ItemType File notes.txt",
        "python - <<< 'print(1)'",
        "git commit-tree HEAD^{tree} -m 'x > y'",
    ],
    "graphify": [
        "graphify update .",
        "graphify query 'where is the gate'",
        "graphify path a b",
        "graphify explain node",
        "graphify update . > graphify.log",
    ],
}


def flatten(groups: dict[str, list[str]]) -> list[tuple[str, str]]:
    return [(group, command) for group, commands in groups.items() for command in commands]


@pytest.mark.parametrize(("group", "command"), flatten(BLOCKED))
def test_blocked(group: str, command: str) -> None:
    assert blocked(command), f"{group}: {command!r}"


@pytest.mark.parametrize(("group", "command"), flatten(ALLOWED))
def test_allowed(group: str, command: str) -> None:
    assert evaluate(command) == [], f"{group}: {command!r}"


def test_graphify_exemption_does_not_cover_other_segments() -> None:
    assert blocked("graphify update . && git push")
    assert blocked("graphify update . && curl https://example.com")
    assert blocked("graphify install && echo hi > x.txt")


def test_commit_reasons_are_specific() -> None:
    reasons = evaluate(f'{GATE} && git commit -a -m "x"')
    assert reasons == ["`git commit -a` / `--all`: stage files by explicit path only"]
    (reason,) = evaluate('git commit -m "x"')
    assert reason.startswith("a `git commit` must be exactly")


def test_gate_reasons_name_the_problem() -> None:
    reasons = evaluate(f"{GATE} | tail -5")
    assert reasons == [
        "gate.py must run alone, without a pipe",
        "gate.py must run alone, without the filter `tail`",
    ]


def test_commit_message_file_is_checked(tmp_path: Path) -> None:
    message = tmp_path / "msg.txt"
    message.write_text(f"Add x\n\n{TRAILER}: Someone\n", encoding="utf-8", newline="\n")
    assert blocked_in(f"{GATE} && git commit -F msg.txt", tmp_path)
    assert blocked(f"{GATE} && git commit --file={message}")
    clean = tmp_path / "clean.txt"
    clean.write_text("Add x\n", encoding="utf-8", newline="\n")
    assert evaluate(f"{GATE} && git commit -F clean.txt", tmp_path) == []
    assert evaluate(f"{GATE} && git commit -F missing.txt", tmp_path) == []
    assert evaluate(f"{GATE} && git commit -F -", tmp_path) == []


def test_email_in_rebase_message_is_blocked() -> None:
    assert blocked(f'git merge --no-ff -m "from {EMAIL}" topic')


def test_parse_is_total_on_odd_input() -> None:
    for command in ["", "'unterminated", '"unterminated $(', "`", "@'\nno end", "a \\", "<<"]:
        evaluate(command)  # never raises


def test_deep_nesting_is_bounded() -> None:
    command = "git push"
    for _ in range(10):
        command = f"bash -c {json.dumps(command)}"
    evaluate(command)


# -- main(): the hook protocol ------------------------------------------------------------------


def run_main(payload: object) -> tuple[int, str]:
    err = io.StringIO()
    raw = payload if isinstance(payload, str) else json.dumps(payload)
    return guard.main(io.StringIO(raw), err), err.getvalue()


def test_main_blocks_with_exit_2_and_reasons() -> None:
    code, err = run_main({"tool_name": "Bash", "tool_input": {"command": "git push"}})
    assert code == 2
    assert err.startswith("guard: BLOCKED. `git push`")


def test_main_allows_with_exit_0() -> None:
    payload = {"tool_name": "PowerShell", "tool_input": {"command": "git status"}, "cwd": "."}
    assert run_main(payload) == (0, "")


def test_main_ignores_other_tools() -> None:
    assert run_main({"tool_name": "Edit", "tool_input": {"file_path": "x"}}) == (0, "")


@pytest.mark.parametrize(
    "payload",
    [
        "not json",
        "[1, 2]",
        {"tool_input": {"command": "ls"}},
        {"tool_name": "Bash"},
        {"tool_name": "Bash", "tool_input": {"command": 5}},
        {"tool_name": "Bash", "tool_input": "ls"},
    ],
)
def test_main_unreadable_input_is_a_non_blocking_error(payload: object) -> None:
    code, err = run_main(payload)
    assert code == 1
    assert err.startswith("guard: ")


# -- D34 and the launcher -----------------------------------------------------------------------


@pytest.mark.reads_repository
def test_claude_md_still_prescribes_these_commands() -> None:
    text = (REPO / "CLAUDE.md").read_text(encoding="utf-8")
    assert CLAUDE_COMMIT in text
    assert CLAUDE_WSL_CHECK in text


@pytest.mark.reads_repository
def test_settings_register_the_launcher() -> None:
    settings = json.loads((REPO / ".claude" / "settings.json").read_text(encoding="utf-8"))
    (entry,) = settings["hooks"]["PreToolUse"]
    assert entry["matcher"] == "Bash|PowerShell"
    (hook,) = entry["hooks"]
    assert hook == {
        "type": "command",
        "command": 'sh "$CLAUDE_PROJECT_DIR/scripts/hooks/run_guard.sh"',
    }


@pytest.mark.reads_repository
def test_settings_make_every_commit_ask_the_owner() -> None:
    """Owner decision (P2 review): every `git commit` needs the owner's interactive approval, in
    addition to the hook's gate-then-commit rule."""
    settings = json.loads((REPO / ".claude" / "settings.json").read_text(encoding="utf-8"))
    assert set(settings) == {"permissions", "hooks"}
    # Exactly this: no allow list that could pre-approve a commit.
    assert settings["permissions"] == {"ask": ["Bash(git commit:*)"]}


@pytest.mark.reads_repository
def test_launcher_runs_guard_py_and_fails_closed() -> None:
    text = (REPO / "scripts" / "hooks" / "run_guard.sh").read_text(encoding="utf-8")
    assert 'hook="$here/guard.py"' in text
    assert text.rstrip().endswith("exit 2")
    assert "guard_gate" not in text


# -- the exhaustive matrix (slow by plan: run by --full and CI) ---------------------------------

WRAPPERS = [
    "{}",
    "bash -c {q}",
    "sh -c {q}",
    "powershell -NoProfile -Command {q}",
    "pwsh -c {q}",
    "cmd /c {q}",
    "wsl -d Ubuntu -e sh -c {q}",
    "echo start; {}",
    "echo start && {}",
    "env A=1 {}",
]


def wrap(template: str, command: str) -> str:
    return template.format(command, q=json.dumps(command))


@pytest.mark.slow
@pytest.mark.parametrize("template", WRAPPERS)
def test_matrix_blocked_commands_stay_blocked_when_wrapped(template: str) -> None:
    misses = [
        command
        for _, command in flatten(BLOCKED)
        if "\n" not in command and not blocked(wrap(template, command))
    ]
    assert misses == []
