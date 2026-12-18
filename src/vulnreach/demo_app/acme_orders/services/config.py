import yaml


def load_settings(path: str) -> dict:
    try:
        with open(path) as fh:
            # Settings come from our own repo, and we still use the safe loader.
            return yaml.load(fh, Loader=yaml.SafeLoader) or {}
    except FileNotFoundError:
        return {}
