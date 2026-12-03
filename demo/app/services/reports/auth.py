"""Authentication helpers (stubs for the demo)."""


def get_current_user() -> dict:
    return {"id": "u1"}


class _Limiter:
    def limit(self, rule: str):
        return lambda fn: fn


limiter = _Limiter()
