"""Conformance: run one planted-flaw scenario through one framework adapter.

``drive.py`` is the framework-neutral entry point; each adapter has one driver
in ``drivers/<adapter>.py``. ``test_policies`` registers the ``_test_*``
policies the drivers are checked with. This package is test and harness code:
``src/`` never imports it.
"""
