#!/bin/bash

# --- CONFIGURATION ---
CONFIG_FILE="/config/config.xml"
API_KEY=${API_KEY:-}
PORT=8686

# Configure-once: NYAMS first-run setup runs a single time, then leaves
# credentials/auth alone forever (restarts must never reset them).
MARKER_FILE="/config/.nyams-init-done"
# Admin password comes from the environment (generated per install and
# stored in NYAMS's protected .env). There is deliberately no default:
# when unset, no known password is set and the user sets one in the web UI.
ADMIN_PASSWORD=${NYAMS_ADMIN_PASSWORD:-}
json_escape() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'; }

echo "Starting Lidarr initialization..."

# --- 2. BACKGROUND AUTOMATION ---
(
  if [ -f "$MARKER_FILE" ]; then
    echo "NYAMS first-run setup already ran once; leaving credentials and settings untouched. Delete $MARKER_FILE from this service's config folder to run it again."
    exit 0
  fi
  if [ -z "$API_KEY" ]; then
    echo "API_KEY is not set; skipping NYAMS first-run setup (no known fallback key will be used)."
    exit 0
  fi
  echo "Waiting for config.xml to be created..."
  while [ ! -f "$CONFIG_FILE" ]; do sleep 2; done

  echo "Setting API Key in config.xml..."
  if grep -q "<ApiKey>.*</ApiKey>" "$CONFIG_FILE"; then
    sed -i "s|<ApiKey>.*</ApiKey>|<ApiKey>$API_KEY</ApiKey>|" "$CONFIG_FILE"
  else
    # If the file is just being created, it might not have the tag yet if it's empty
    # or it might have just the root tag. Lidarr usually populates it.
    # But let's be safe and wait a bit more if it's missing.
    sleep 5
    sed -i "s|<ApiKey>.*</ApiKey>|<ApiKey>$API_KEY</ApiKey>|" "$CONFIG_FILE"
  fi

  echo "Waiting for Lidarr API to become available..."

  # Wait for Lidarr to be healthy (up to 2 minutes)
  MAX_RETRIES=24
  RETRY_COUNT=0
  until [ "$(curl -s -o /dev/null -w "%{http_code}" "http://localhost:$PORT/ping")" == "200" ] || [ $RETRY_COUNT -eq $MAX_RETRIES ]; do
    sleep 5
    RETRY_COUNT=$((RETRY_COUNT + 1))
  done

  if [ $RETRY_COUNT -eq $MAX_RETRIES ]; then
    echo "Error: Lidarr API did not become available in time."
    exit 1
  fi

  echo "Lidarr is up! Applying Zero-Config..."

  sleep 5

  # A. Setup Root Folder (/data/music)
  curl -s -X POST "http://localhost:$PORT/api/v1/rootfolder?apikey=$API_KEY" \
    -H "Content-Type: application/json" \
    -d '{"path": "/data/music"}'

  sleep 1

  if [ "${QBITTORRENT_LOCAL_ENABLED:-true}" = "true" ]; then
  # B. Setup qBittorrent Download Client
  QBIT_HOST=${QBITTORRENT_HOST:-"qbittorrent"}
  curl -s -X POST "http://localhost:$PORT/api/v1/downloadclient?apikey=$API_KEY" \
    -H "Content-Type: application/json" \
    -d '{
            "enable": true,
            "name": "qBittorrent (NYAMS)",
            "implementation": "Qbittorrent",
            "configContract": "QbittorrentSettings",
            "fields": [
                {"name": "host", "value": "'"$QBIT_HOST"'"},
                {"name": "port", "value": 8081},
                {"name": "username", "value": "admin"},
                {"name": "password", "value": "'"$(json_escape "$ADMIN_PASSWORD")"'"}
            ]
        }'

  sleep 1
  fi

  # C. Finalize Host Config: Enable forms auth (required) + set admin password from NYAMS_ADMIN_PASSWORD if provided
  # We fetch current config to preserve other settings
  CURRENT_HOST_CONFIG=$(curl -s "http://localhost:$PORT/api/v1/config/host?apikey=$API_KEY")

  sleep 1

  # Replace values carefully, handling both string values and nulls
  NEW_HOST_CONFIG=$(printf '%s' "$CURRENT_HOST_CONFIG" |
    sed -E 's#"authenticationMethod": *(null|"[^"]*")#"authenticationMethod":"forms"#' |
    sed -E 's#"authenticationRequired": *(null|"[^"]*")#"authenticationRequired":"enabled"#' |
    sed -E 's#"username": *(null|"[^"]*")#"username":"admin"#')
  if [ -n "$ADMIN_PASSWORD" ]; then
    ESCAPED_PASSWORD=$(json_escape "$ADMIN_PASSWORD" | sed -e 's/[&#\\]/\\&/g')
    NEW_HOST_CONFIG=$(printf '%s' "$NEW_HOST_CONFIG" |
      sed -E "s#\"password\": *(null|\"[^\"]*\")#\"password\":\"$ESCAPED_PASSWORD\"#" |
      sed -E "s#\"passwordConfirmation\": *(null|\"[^\"]*\")#\"passwordConfirmation\":\"$ESCAPED_PASSWORD\"#")
  else
    echo "NYAMS_ADMIN_PASSWORD is not set; leaving the admin password unset. Set it in the web UI on first sign-in."
  fi

  curl -s -X PUT "http://localhost:$PORT/api/v1/config/host/1?apikey=$API_KEY" \
    -H "Content-Type: application/json" \
    -d "$NEW_HOST_CONFIG"

  sleep 1

  touch "$MARKER_FILE"
  echo "Lidarr Zero-Config Complete!"
) &
