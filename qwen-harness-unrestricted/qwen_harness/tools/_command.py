from qwen_harness.workspace import CommandResult

# Two minutes is enough for nearly every useful command in an assessment, and a command that needs
# longer is usually a whole-filesystem scan or brute force that would eat the job's budget for one
# chance at a result. The model can still pass a larger timeout_seconds when it really needs one.
DEFAULT_TIMEOUT_SECONDS = 120


class CommandFailed(RuntimeError):
    pass


def describe(result: CommandResult, timeout_seconds: int) -> str:
    """Return the output, or raise so the failure is visible as a failure in the graph."""
    sections = [f"{name}:\n{text.rstrip()}" for name, text in (("stdout", result.stdout), ("stderr", result.stderr))
                if text.strip()]  # fmt: skip
    body = "\n\n".join(sections) or "(no output)"
    if result.timed_out:
        raise CommandFailed(
            f"stopped after {timeout_seconds} seconds — that command was too slow to be worth the budget it "
            f"cost. Narrow it to the target and the files you actually need (never search the whole filesystem), "
            f"or pass a larger timeout_seconds only when you are sure it pays off.\n{body}"
        )
    if result.exit_code != 0:
        raise CommandFailed(f"exit code {result.exit_code}\n{body}")
    return body
