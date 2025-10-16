class Plugin:
    name: str = "base"

    async def discover(self, inputs):  # type: ignore[no-untyped-def]
        return []


