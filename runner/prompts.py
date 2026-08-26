"""Prompt shared by every arm."""

PROMPT_TMPL = """We're currently solving the following issue within our repository.
Here's the issue text:
--- BEGIN ISSUE ---
{issue}
--- END ISSUE ---

Please solve this issue for us.
Use the command line to run the relevant tests if useful; the repository tooling is in place.
When you are done, ensure the repository working tree contains your fix and leave it in place.
At the very end, reply with a short summary of your changes.
"""
