"""Exceptions raised by the library and structured partial errors.

A partial error is a dict {"code", "message"} plus optional "kind" (resource kind) and
"target" (namespace/name). Messages never contain kubeconfig content, tokens or file contents.
"""
from typing import Optional

ERROR_CODES = (
    "kubectl_missing",         # kubectl is not installed
    "read_failed",             # a resource list could not be read
    "read_timeout",            # a kubectl call timed out
    "guest_info_failed",       # the guest OS info of one VM could not be read
    "bundle_no_yamls",         # the support bundle has no yamls/ directory
    "bundle_file_unreadable",  # one bundle file could not be read or parsed
    "vm_parse_failed",         # one VM object could not be normalised
    "metrics_failed",          # a Prometheus query failed
    "metrics_timeout",         # a Prometheus query timed out
)


class HarvesterReportsError(Exception):
    """Base class of every error raised by harvester-reports."""

    def __init__(self, message: str, code: Optional[str] = None):
        super().__init__(message)
        self.code = code


class SourceError(HarvesterReportsError):
    """The cluster or bundle could not be read at all."""


class ConfigError(HarvesterReportsError, ValueError):
    """Invalid arguments, configuration or input file."""


def make_error(code: str, message: str, kind: Optional[str] = None, target: Optional[str] = None) -> dict:
    err = {"code": code, "message": message}
    if kind:
        err["kind"] = kind
    if target:
        err["target"] = target
    return err
