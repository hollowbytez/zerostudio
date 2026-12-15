class ZeonError(Exception):
    pass


class CryptoCoreUnavailable(ZeonError):
    pass


class CryptoContractError(ZeonError):
    pass


class CryptoOperationError(ZeonError):
    pass


class MemoryOverlapError(ZeonError):
    pass


class PromptTooLongError(ZeonError):
    pass


class FramingError(ZeonError):
    pass


class BackendUnavailable(ZeonError):
    pass


class BackendError(ZeonError):
    pass


class TunnelError(ZeonError):
    pass


class AttestationError(ZeonError):
    def __init__(self, reason: str, detail: str = "") -> None:
        self.reason = reason
        self.detail = detail
        super().__init__(f"{reason}: {detail}" if detail else reason)