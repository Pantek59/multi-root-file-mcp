#!/bin/sh
# Config delivery (brief section 14):
# - CONFIG_JSON set (and CONFIG_PATH unset): the config comes from the env.
# - CONFIG_PATH set: the config file path comes from the env.
# - neither set: default to the in-image /config/config.json.
# Setting both intentionally remains a startup error (validated in config.ts).
if [ -z "${CONFIG_JSON:-}" ] && [ -z "${CONFIG_PATH:-}" ]; then
  export CONFIG_PATH=/config/config.json
fi
exec "$@"
