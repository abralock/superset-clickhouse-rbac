from __future__ import annotations

from typing import Union

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry


def make_session(verify: Union[bool, str], retries: int = 3,
                 backoff_factor: float = 1.0) -> requests.Session:
    """Session retrying 429/5xx and connection errors; callers use raise_for_status()."""
    retry = Retry(
        total=retries,
        backoff_factor=backoff_factor,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=None,
        raise_on_status=False,
    )
    adapter = HTTPAdapter(max_retries=retry)
    session = requests.Session()
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    session.verify = verify
    return session
