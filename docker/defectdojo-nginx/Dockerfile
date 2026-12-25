# Hardened DefectDojo nginx image (static files + reverse proxy to uwsgi) for the test DefectDojo.
#
#   docker build --platform linux/amd64 -t repo-scan-defectdojo-nginx:dev docker/defectdojo-nginx
# amd64 only (upstream publishes no other platform). Building needs internet
# (Alpine security updates); the image needs nothing at runtime.
#
# Only change: `apk upgrade` to pick up the latest Alpine security fixes
# (0 fixable HIGH/CRITICAL, see AGENTS.md §8). Upstream entrypoint and config are kept.
ARG DEFECTDOJO_VERSION=3.6.201
FROM defectdojo/defectdojo-nginx:${DEFECTDOJO_VERSION}

USER root
RUN apk upgrade --no-cache
USER 1001
