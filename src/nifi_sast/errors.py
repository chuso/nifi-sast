"""Errors that stop an analysis. They map to exit code 2."""


class NifiSastError(Exception):
    """Base class for errors that prevent the tool from completing an analysis."""


class InvalidFlowFileError(NifiSastError):
    """A file passed to the tool cannot be analysed as a NiFi flow."""


class ConfigurationError(NifiSastError):
    """The configuration file or the packaged data is invalid."""
