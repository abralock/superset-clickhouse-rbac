"""Safety net: modules that change DefectDojo run only against the dev/CI DefectDojo.

test_e2e_sync deletes Products/findings and takes away the dd_sync user's access (its
global role on 2.40, its staff status on 3.x);
test_seed re-runs the seed script. Each sets MUTATES_DEFECTDOJO = True. Against any
DefectDojo other than the compose service `defectdojo-nginx` they fail before touching it.
"""
from __future__ import annotations

import os
from urllib.parse import urlsplit

import pytest

DEV_DD_HOST = "defectdojo-nginx"


@pytest.fixture(scope="module", autouse=True)
def _only_dev_defectdojo(request):
    if not getattr(request.module, "MUTATES_DEFECTDOJO", False):
        return
    url = os.environ.get("DD_API_URL", "")
    host = urlsplit(url).hostname
    if host != DEV_DD_HOST:
        pytest.fail("%s changes DefectDojo (deletes Products, edits the sync user's access) "
                    "and runs only against the dev/CI DefectDojo at host %r; DD_API_URL=%r. "
                    "Never point it at a real DefectDojo."
                    % (request.module.__name__, DEV_DD_HOST, url), pytrace=False)
