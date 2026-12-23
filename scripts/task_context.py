"""Private-task reader. Its CLI deliberately has no secret-output operation."""
import argparse
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import parse_qsl, unquote, urlsplit

MAX_TASK_BYTES = 64 * 1024
TOKEN = re.compile(r"(?:github_pat_|gh[pousr]_)[A-Za-z0-9_]{10,512}")
TOKEN_FIELD = re.compile(r"^\[\s*Github\s+Token\s*\]\s*(\S+)", re.I | re.M)
REPOSITORY = re.compile(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\.git")
PRIVATE_FIELD = re.compile(
    r'''(?:\[\s*(?:api[\s_-]*(?:key|token)|access[\s_-]*token|authorization)\s*\][\s:：=]*'''
    r'''|(?:api[\s_-]*(?:key|token)|access[\s_-]*token|authorization)\s*[:：=]\s*)'''
    r'''(?:Bearer\s+)?["']?([^\s"'，,；;）)]+)''', re.I,
)
NODE_URI = re.compile(r'''(?:socks5|socks|hyrakenx|hyraken-pro|hyraken-nw)://[^\s<>"']+''', re.I)


def redact_text(text: str) -> str:
    # Capture private values before removing their fields so repeated mentions
    # and decoded seeds cannot escape the same read-only context boundary.
    private_values = [match[1] for match in PRIVATE_FIELD.finditer(text)]
    nodes = [match.group() for match in NODE_URI.finditer(text)]
    for node in nodes:
        try:
            parsed = urlsplit(node)
            for value in (parsed.username, parsed.password):
                if value:
                    private_values.extend((value, unquote(value)))
            private_values.extend(value for key, value in parse_qsl(parsed.query)
                                  if key.lower() in ("key", "password", "seed", "client_secret") and value)
        except ValueError:
            pass
    text = PRIVATE_FIELD.sub("[PRIVATE CREDENTIAL REDACTED]", text)
    text = NODE_URI.sub("[PRIVATE NODE REDACTED]", text)
    for value in sorted(set(private_values), key=len, reverse=True):
        if len(value) >= 12:
            text = text.replace(value, "[REDACTED]")
    text = re.sub(r"^.*\[\s*Github\s+Token\s*\].*$", "[Github Token] [REDACTED]", text, flags=re.I | re.M)
    # Cross-project task inputs can also embed VPS/WordPress credentials inline.
    # Redact the complete credential line; a safe context reader never needs these values.
    text = re.sub(r"^.*(?:(?:root@|VPS).*密码|密码\s*(?:[:：=]|是|为)|(?:password|passwd|client[_ -]?secret|api[_ -]?token)\s*[:：=]).*$", "[PRIVATE CREDENTIAL REDACTED]", text, flags=re.I | re.M)
    return TOKEN.sub("[REDACTED]", text)


def credential(text: str) -> str:
    """Only authenticated transport/askpass callers may consume this value."""
    match = TOKEN_FIELD.search(text)
    if match is None or TOKEN.fullmatch(match[1]) is None:
        raise ValueError("Task credential missing or invalid")
    return match[1]


def public_context(text: str) -> dict:
    task = re.search(r'^\[\s*Task\s+No\.\s*\]\s*"([^"\n]+)"', text, re.I | re.M)
    repo = re.search(r"^\[\s*交付仓库\s*\]\s*(\S+)", text, re.M)
    if task is None or repo is None or REPOSITORY.fullmatch(repo[1]) is None:
        raise ValueError("Task metadata missing or unsafe repository address")
    try:
        credential(text)
        present = True
    except ValueError:
        present = False
    return {
        "task_no": task[1].strip(),
        "repository": repo[1],
        "credential_present": present,
        "task_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
    }


def read_task(path: Path) -> str:
    with path.open("rb") as file:
        raw = file.read(MAX_TASK_BYTES + 1)
    if len(raw) > MAX_TASK_BYTES:
        raise ValueError("Task exceeds bounded input limit")
    return raw.decode("utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--task", type=Path, default=Path(__file__).resolve().parents[1] / "Prompt/Task-Now.txt")
    parser.add_argument("--redacted", action="store_true")
    args = parser.parse_args()
    text = read_task(args.task)
    print(redact_text(text) if args.redacted else json.dumps(public_context(text), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
