# conformance

`python -I conformance/drive.py --adapter <name> --scenario <path.json> [--test-policy <name>] [--core-src <path>] [--redactor <path>]` runs one scenario through `drivers/<name>.py` and prints one JSON line: `adapter`, `framework`, `framework_version`, `pinned_version`, `observed`, `note`, `tool_ran`, `tool_input_seen`. Exit 0 on success, 2 on a harness error (message on stderr).

`observed` is `blocked`, `warned`, `modified` or `not_covered`. `modified` means the framework will run the tool with rewritten input, carried in `tool_input_seen`; the driver does not verify neutralisation, so the caller must (e.g. the evals canary run). It is never reported as `blocked`.

Version drift (`framework_version` != `pinned_version`) warns on stderr with both versions and proceeds. Full contract: the `drive.py` docstring.

**Note for Task 6 (bulletproof-evals):** `bulletproof_core.policies.policy_names()` reads the live registry, so policies added by `test_policies.register()` appear in it once registered. Test policies are named `_test_*`; do not treat them as ported product policies.
