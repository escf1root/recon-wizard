"""Stage checkpointing for --resume. State lives in <output_dir>/state.json."""
import json
import os
import tempfile

STAGES = ("subdomains", "httpx", "wayback", "katana", "uro", "classify", "js", "nuclei", "vuln")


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

    def completed(self, name):
        return self.data.get(name) is True

    def finish_empty(self, name):
        """Record a stage that was selected but had no input to process."""
        self.data[name] = True
        self.data["running"] = None
        self._save()

    def reopen_incomplete(self, selected=None):
        """Reopen selected stages downstream of the first unfinished stage."""
        pending = self.data.get("running")
        try:
            start = STAGES.index(pending)
        except ValueError:
            return
        for name in STAGES[start:]:
            self.data.pop(name, None)
        self.data["running"] = None
        self._save()

    def done(self, name):
        self.data[name] = True
        self.data["running"] = None
        self._save()

    def start(self, name):
        """Persist the active stage before work, so crashes rerun that stage."""
        self.data["running"] = name
        self._save()

    def save_config(self, config):
        self.data["config"] = config
        self._save()

    def get_config(self):
        config = self.data.get("config", {})
        return config if isinstance(config, dict) else {}

    def _save(self):
        directory = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(directory, exist_ok=True)
        fd, temp_path = tempfile.mkstemp(prefix=".state-", suffix=".tmp", dir=directory)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(self.data, f, indent=2)
                f.flush()
                os.fsync(f.fileno())
            os.replace(temp_path, self.path)
        except BaseException:
            try:
                os.unlink(temp_path)
            except OSError:
                pass
            raise


def load_config(output_dir):
    """Load saved scan settings from an output directory, if available."""
    return State(os.path.join(output_dir, "state.json"), resume=True).get_config()
