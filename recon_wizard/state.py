"""Stage checkpointing for --resume. State lives in <output_dir>/state.json."""
import json
import os


class State:
    def __init__(self, path, resume=False):
        self.path = path
        self.resume = resume
        self.data = {}
        if resume and os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as f:
                    self.data = json.load(f)
            except (OSError, ValueError):
                self.data = {}

    def skip(self, name):
        """True when resuming and stage already finished."""
        return self.resume and self.data.get(name) is True

    def done(self, name):
        self.data[name] = True
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump(self.data, f, indent=2)
