# Hardened Airflow 3 image for the sandbox / test Airflow (UI, scheduler, DAG runs).
#
# Build context is THIS directory:
#   docker build -t repo-scan-airflow:dev docker/airflow
# Multi-platform (amd64 + arm64: the upstream base is multi-arch). Building needs
# internet (PyPI, only when requirements-security.txt has pins); the image needs
# nothing at runtime.
#
# Hardening (0 fixable HIGH/CRITICAL, see AGENTS.md §8):
#   * apt-get upgrade: the base's packages come from the Docker Hardened Images
#     Debian repository, which publishes fixes between Airflow releases (for
#     example linux-libc-dev 6.12.122, 45 HIGH kernel CVEs, 2026-12)
#   * the one finding of the stock slim image (pip's vendored pkg_resources, which
#     Trivy reports as setuptools 70.3.0) is removed, see below
#   * pins for other vulnerable packages go in requirements-security.txt
# Upstream USER (airflow, uid 50000), WORKDIR, ENTRYPOINT and CMD are kept unchanged.
# Everything runs as the airflow user in the image's own environment
# (/home/airflow/.local); root is used only for apt-get upgrade and to purge
# python3-pip, then USER 50000.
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
    if grep -qE '^[[:space:]]*[^#[:space:]]' /tmp/requirements-security.txt; then \
        pip install --no-cache-dir --no-deps --disable-pip-version-check \
            -r /tmp/requirements-security.txt; \
    fi; \
    rm -f /tmp/requirements-security.txt

# The stock image's only fixable finding (setuptools 70.3.0, CVE-2025-47273) is
# not an installed package: it is the pkg_resources that pip 26.3.x vendors
# (pip/_vendor/pkg_resources, listed in pip/_vendor/bom.cdx.json). The CVE is in
# setuptools.package_index, which is not part of pip's vendored pkg_resources, so
# this is a version-match finding. pip's default metadata backend is
# importlib.metadata, so the copy is unused. Remove the vendored module of the airflow user's pip (user site, /home/airflow/.local)
# with its bom.cdx.json / vendor.txt entries. Each step is asserted, so another
# pip layout fails the build here instead of silently skipping the patch.
#
# The Debian python3-pip package carries the same vendored copy
# (/usr/lib/python3/dist-packages/pip/_vendor/pkg_resources); nothing depends on
# it, so it is purged below. What stays: the wheel
# /usr/share/python-wheels/pip-26.3.1-py3-none-any.whl (package python3-pip-whl,
# which python3.13 depends on, so it cannot be removed). It still contains the
# vendored pkg_resources, but it is a zip that no Python in the image imports,
# and Trivy 0.77 does not report it (the file belongs to an OS package, and Trivy's Python analyzers do not open .whl archives).
USER root
RUN set -eux; export DEBIAN_FRONTEND=noninteractive; \
    apt-get update; \
    apt-get upgrade -y --no-install-recommends; \
    dpkg-query -W -f='${Package}\n' > /tmp/pkgs.before; \
    apt-get purge -y python3-pip; \
    dpkg-query -W -f='${Package}\n' > /tmp/pkgs.after; \
    echo "removed packages:"; comm -23 /tmp/pkgs.before /tmp/pkgs.after; \
    [ "$(comm -23 /tmp/pkgs.before /tmp/pkgs.after | tr '\n' ' ')" = "python3-pip " ]; \
    apt-get clean; rm -rf /var/lib/apt/lists/* /tmp/pkgs.before /tmp/pkgs.after
USER 50000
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
data["dependencies"] = [d for d in data.get("dependencies", []) if d.get("ref") != ref]
for d in data["dependencies"]:
    d["dependsOn"] = [r for r in d.get("dependsOn", []) if r != ref] if "dependsOn" in d else None
    if d["dependsOn"] is None:
        del d["dependsOn"]
out = json.dumps(data, indent=2) + "\n"
assert "setuptools" not in out, f"setuptools still referenced in {bom}"
bom.write_text(out)
vt = v / "vendor.txt"
lines = vt.read_text().splitlines()
assert sum(l.startswith("setuptools==") for l in lines) == 1, f"unexpected {vt}"
vt_out = "\n".join(l for l in lines if not l.startswith("setuptools==")) + "\n"
assert "setuptools" not in vt_out, f"setuptools still referenced in {vt}"
vt.write_text(vt_out)
print("removed vendored pkg_resources from", v)
EOF

# Checks: dependency constraints, pip still works without the vendored module, Airflow starts.
RUN set -eu; pip check; pip list >/dev/null; airflow version
