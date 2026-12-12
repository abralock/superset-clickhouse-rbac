# Hardened Airflow 3 image for the sandbox / test Airflow (UI, scheduler, DAG runs).
#
# Build context is THIS directory:
#   docker build -t repo-scan-airflow:dev docker/airflow
# Multi-platform (amd64 + arm64: the upstream base is multi-arch). Building needs
# internet (PyPI, only when requirements-security.txt has pins); the image needs
# nothing at runtime.
#
# Hardening (0 fixable HIGH/CRITICAL, see AGENTS.md §8):
#   * the one finding of the stock slim image (pip's vendored pkg_resources, which
#     Trivy reports as setuptools 70.3.0) is removed, see below
#   * pins for other vulnerable packages go in requirements-security.txt
# Upstream USER (airflow, uid 50000), WORKDIR, ENTRYPOINT and CMD are kept unchanged.
# Everything runs as the airflow user in the image's own environment
# (/home/airflow/.local): no USER root.
#
# The build fails in seconds if requirements-security.txt was reviewed for another
# Airflow version, and at the end on broken dependency constraints (pip check).

ARG AIRFLOW_VERSION=3.4.1
FROM apache/airflow:slim-${AIRFLOW_VERSION}-python3.13
ARG AIRFLOW_VERSION

# Version guard first, so a version bump without reviewing the pins fails in
# seconds: the pins were chosen for the version named on the reviewed-for line.
COPY --chown=airflow:0 requirements-security.txt /tmp/requirements-security.txt
RUN set -eu; \
    reviewed="$(sed -n 's/^# reviewed-for: *\([^ ]*\) *$/\1/p' /tmp/requirements-security.txt)"; \
    installed="$(python -c 'import airflow; print(airflow.__version__)')"; \
    if [ "$reviewed" != "$AIRFLOW_VERSION" ] || [ "$installed" != "$AIRFLOW_VERSION" ]; then \
        echo "requirements-security.txt was reviewed for ${reviewed:-<none>}, image is ${AIRFLOW_VERSION} (airflow.__version__ ${installed:-<none>}): review the pins"; \
        exit 1; \
    fi

# Python: security upgrades. --no-deps keeps Airflow's own dependency set as shipped.
# Skipped while requirements-security.txt has no pins.
RUN set -eux; \
    if grep -qE '^[^#[:space:]]' /tmp/requirements-security.txt; then \
        pip install --no-cache-dir --no-deps --disable-pip-version-check \
            -r /tmp/requirements-security.txt; \
    fi; \
    rm -f /tmp/requirements-security.txt

# The stock image's only fixable finding (setuptools 70.3.0, CVE-2025-47273) is
# not an installed package: it is the pkg_resources that pip 26.3.x vendors
# (pip/_vendor/pkg_resources, listed in pip/_vendor/bom.cdx.json). pip's default
# metadata backend is importlib.metadata, so the copy is unused. Remove the
# vendored module together with its bom.cdx.json / vendor.txt entries (the package
# is gone, not just its metadata). Each step is asserted, so another pip layout
# fails the build here instead of silently skipping the patch.
RUN python - <<'EOF'
import json
from pathlib import Path
import pip
v = Path(pip.__file__).parent / "_vendor"
mod = v / "pkg_resources"
assert (mod / "__init__.py").is_file(), f"unexpected pip layout in {v}; review the pkg_resources removal"
for f in mod.iterdir():
    f.unlink()
mod.rmdir()
bom = v / "bom.cdx.json"
data = json.loads(bom.read_text())
assert [c["name"] for c in data["components"]].count("setuptools") == 1, f"unexpected {bom}"
ref = next(c["bom-ref"] for c in data["components"] if c["name"] == "setuptools")
data["components"] = [c for c in data["components"] if c["name"] != "setuptools"]
for d in data.get("dependencies", []):
    d["dependsOn"] = [r for r in d.get("dependsOn", []) if r != ref] if "dependsOn" in d else None
    if d["dependsOn"] is None:
        del d["dependsOn"]
bom.write_text(json.dumps(data, indent=2) + "\n")
vt = v / "vendor.txt"
lines = vt.read_text().splitlines()
assert sum(l.startswith("setuptools==") for l in lines) == 1, f"unexpected {vt}"
vt.write_text("\n".join(l for l in lines if not l.startswith("setuptools==")) + "\n")
print("removed vendored pkg_resources from", v)
EOF

# Checks: dependency constraints, pip still works without the vendored module, Airflow starts.
RUN set -eu; pip check; pip list >/dev/null; airflow version
