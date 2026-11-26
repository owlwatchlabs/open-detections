"""One CloudTrail event, as the rules read it: a dict with deepget("a.b.c")."""


class Record(dict):
    def deepget(self, path, default=None):
        """The value at a dotted path, or default when a part is missing or the value is None."""
        current = self
        for key in path.split("."):
            if isinstance(current, dict) and key in current:
                current = current[key]
            else:
                return default
        return current if current is not None else default
