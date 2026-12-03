# Image used by action.yml. It runs as root because GitHub requires Docker actions to run as the
# default user so they can write to the mounted workspace. The published image runs as non-root.
# release.yml bumps this tag on every release.
FROM ghcr.io/drk1rd/shorline:0.1.0
USER root
ENTRYPOINT ["/usr/local/bin/shorline-action"]
