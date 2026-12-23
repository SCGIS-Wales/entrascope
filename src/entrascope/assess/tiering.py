"""The published tiering of Microsoft Graph application permissions.

It is somebody else's work under a licence of its own, so it is downloaded and
not shipped. The digest in ``config/assess/tiers.yaml`` pins the exact file.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from entrascope.assess.store import assess_root, private_folder, write_private
from entrascope.config import Config, load_assess_config
from entrascope.http import request, session_scope
from entrascope.logger import get_logger
from entrascope.models import ApiCallError, ConfigError

log = get_logger(__name__)


def intact(content: bytes, digest: str) -> bool:
    """Return whether this is the file that was pinned."""
    return hashlib.sha256(content).hexdigest() == digest


def load_dataset(config: Config, path: Path | None = None) -> bytes | None:
    """Return the pinned dataset: the file named, the kept copy, or a download.

    Nothing is returned when it cannot be had, and the run then says that tiers
    were not assessed. A file somebody named is different: if that is wrong,
    they are told.
    """
    assess = load_assess_config(config)
    pinned = assess.tiers.dataset
    if path is not None:
        content = path.read_bytes()
        if not intact(content, pinned.sha256):
            raise ConfigError(
                f"{path} is not {pinned.name} {pinned.version}. Its digest does "
                "not match the one in config/assess/tiers.yaml."
            )
        return content
    settings = assess.sources.collection
    kept = assess_root(settings) / f"{pinned.name}-{pinned.version}.json"
    if kept.is_file() and intact(kept.read_bytes(), pinned.sha256):
        return kept.read_bytes()
    try:
        with session_scope(config) as session:
            content = request(session, "GET", pinned.url, config).content
    except ApiCallError as error:
        log.warning("could not download %s: %s", pinned.name, error)
        return None
    if not intact(content, pinned.sha256):
        log.warning("%s did not match its pinned digest and was refused", pinned.name)
        return None
    private_folder(kept.parent, settings)
    write_private(kept, content, settings)
    return content
