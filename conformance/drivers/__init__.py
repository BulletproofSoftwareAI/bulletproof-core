"""Conformance drivers, one module per adapter, loaded by file name.

Each module exports ``FRAMEWORK: str``, ``PINNED_VERSION: str`` and
``run(scenario: dict, policy_name: str, *, test_policy: bool) -> dict``.
``drive.py`` passes ``test_policy`` as a keyword; it is True only when
``--test-policy`` selected the policy, and only then may the driver register
``conformance.test_policies`` (in whatever process runs the policy).

The dict has the keys ``framework``, ``framework_version``,
``pinned_version``, ``observed`` (``blocked``, ``warned``, ``modified`` or
``not_covered``), ``note`` (str or None), ``tool_ran`` (bool, or None where
the driver cannot observe it) and ``tool_input_seen`` (object or None; on
``modified``, the rewritten input the tool will run with). Adding an adapter
means adding a file here; there is no registry to edit.
"""
