"""Service-layer exceptions. Routes translate these into HTTP responses."""


class ServiceError(Exception):
    pass


class FileNotFound(ServiceError):
    pass


class AccessDenied(ServiceError):
    pass


class IntegrityFailure(ServiceError):
    """Decryption failed authentication or the SHA-256 hash did not match."""

    def __init__(self, message: str, *, stage: str, expected: str | None = None, actual: str | None = None):
        super().__init__(message)
        self.stage = stage  # "gcm" or "sha256"
        self.expected = expected
        self.actual = actual


class ShareError(ServiceError):
    pass
