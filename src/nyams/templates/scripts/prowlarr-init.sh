#!/bin/bash

# --- CONFIGURATION ---
CONFIG_FILE="/config/config.xml"
API_KEY=${API_KEY:-}
PORT=9696

# Configure-once: NYAMS first-run setup runs a single time, then leaves
# credentials/auth alone forever (restarts must never reset them).
MARKER_FILE="/config/.nyams-init-done"
# Admin password comes from the environment (generated per install and
# stored in NYAMS's protected .env). There is deliberately no default:
# when unset, no known password is set and the user sets one in the web UI.
ADMIN_PASSWORD=${NYAMS_ADMIN_PASSWORD:-}
json_escape() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'; }
FLARESOLVERR_URL=${FLARESOLVERR_URL:-"http://flaresolverr:8191"}
SONARR_URL=${PROWLARR_SONARR_URL:-"http://sonarr:8989"}
RADARR_URL=${PROWLARR_RADARR_URL:-"http://radarr:7878"}
LIDARR_URL=${PROWLARR_LIDARR_URL:-"http://lidarr:8686"}

echo "Starting Prowlarr initialization..."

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
    # Give it a moment if file was just touched
    sleep 5
    sed -i "s|<ApiKey>.*</ApiKey>|<ApiKey>$API_KEY</ApiKey>|" "$CONFIG_FILE"
  fi

  echo "Waiting for Prowlarr API to become available..."

  # Wait for Prowlarr to be healthy (up to 2 minutes)
  MAX_RETRIES=24
  RETRY_COUNT=0
  until [ "$(curl -s -o /dev/null -w "%{http_code}" "http://localhost:$PORT/ping")" == "200" ] || [ $RETRY_COUNT -eq $MAX_RETRIES ]; do
    sleep 5
    RETRY_COUNT=$((RETRY_COUNT + 1))
  done

  if [ $RETRY_COUNT -eq $MAX_RETRIES ]; then
    echo "Error: Prowlarr API did not become available in time."
    exit 1
  fi

  echo "Prowlarr is up! Applying Zero-Config..."

  sleep 5

  if [ "${FLARESOLVERR_ENABLED:-true}" = "true" ]; then
  # A. Setup FlareSolverr (Indexer Proxy)
  # 1. Create 'fs' tag and extract its ID (robust parsing without jq)
  RESPONSE=$(curl -s -X POST "http://localhost:$PORT/api/v1/tag?apikey=$API_KEY" \
    -H "Content-Type: application/json" \
    -d '{"label": "fs"}')

  sleep 1

  TAG_ID=$(echo "$RESPONSE" | tr -d ' \n\r' | grep -o '"id":[0-9]*' | cut -d: -f2)

  if [ -z "$TAG_ID" ]; then
    echo "Warning: Could not extract Tag ID from response. Falling back to ID 1."
    TAG_ID=1
  fi

  fi

  if [ "${QBITTORRENT_LOCAL_ENABLED:-true}" = "true" ]; then
  # B. Setup qBittorrent Download Client
  QBIT_HOST=${QBITTORRENT_HOST:-"qbittorrent"}
  curl -s -X POST "http://localhost:$PORT/api/v1/downloadclient?apikey=$API_KEY" \
    -H "Content-Type: application/json" \
    -d '{
            "enable": true,
            "name": "qBittorrent (NYAMS)",
            "implementation": "QBittorrent",
            "configContract": "QBittorrentSettings",
            "protocol": "torrent",
            "priority": 1,
            "categories": [],
            "fields": [
                {"name": "host", "value": "'"$QBIT_HOST"'"},
                {"name": "port", "value": 8081},
                {"name": "useSsl", "value": false},
                {"name": "username", "value": "admin"},
                {"name": "password", "value": "'"$(json_escape "$ADMIN_PASSWORD")"'"},
                {"name": "category", "value": "prowlarr"},
                {"name": "initialState", "value": 0},
                {"name": "sequentialOrder", "value": false},
                {"name": "firstAndLast", "value": false},
                {"name": "contentLayout", "value": 0}
            ]
        }'

  sleep 1
  fi

  # C. Link Sonarr
  PROWL_HOST=${PROWLARR_HOST:-"prowlarr"}
  if [ -n "$SONARR_API_KEY" ]; then
    curl -s -X POST "http://localhost:$PORT/api/v1/applications?apikey=$API_KEY" \
      -H "Content-Type: application/json" \
      -d '{
                "name": "Sonarr (NYAMS)",
                "implementation": "Sonarr",
                "configContract": "SonarrSettings",
                "syncLevel": "addOnly",
                "fields": [
                    {"name": "prowlarrUrl", "value": "http://'"$PROWL_HOST"':9696"},
                    {"name": "baseUrl", "value": "'"$SONARR_URL"'"},
                    {"name": "apiKey", "value": "'"$SONARR_API_KEY"'"}
                ]
            }'
    sleep 1
  fi

  # D. Link Radarr
  if [ -n "$RADARR_API_KEY" ]; then
    curl -s -X POST "http://localhost:$PORT/api/v1/applications?apikey=$API_KEY" \
      -H "Content-Type: application/json" \
      -d '{
                "name": "Radarr (NYAMS)",
                "implementation": "Radarr",
                "configContract": "RadarrSettings",
                "syncLevel": "addOnly",
                "fields": [
                    {"name": "prowlarrUrl", "value": "http://'"$PROWL_HOST"':9696"},
                    {"name": "baseUrl", "value": "'"$RADARR_URL"'"},
                    {"name": "apiKey", "value": "'"$RADARR_API_KEY"'"}
                ]
            }'
    sleep 1
  fi

  # E. Link Lidarr
  if [ -n "$LIDARR_API_KEY" ]; then
    curl -s -X POST "http://localhost:$PORT/api/v1/applications?apikey=$API_KEY" \
      -H "Content-Type: application/json" \
      -d '{
                "name": "Lidarr (NYAMS)",
                "implementation": "Lidarr",
                "configContract": "LidarrSettings",
                "syncLevel": "addOnly",
                "fields": [
                    {"name": "prowlarrUrl", "value": "http://'"$PROWL_HOST"':9696"},
                    {"name": "baseUrl", "value": "'"$LIDARR_URL"'"},
                    {"name": "apiKey", "value": "'"$LIDARR_API_KEY"'"}
                ]
            }'
    sleep 1
  fi

  # F. Finalize Host Config: Enable forms auth (required) + set admin password from NYAMS_ADMIN_PASSWORD if provided
  CURRENT_HOST_CONFIG=$(curl -s "http://localhost:$PORT/api/v1/config/host?apikey=$API_KEY")

  sleep 1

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

  if [ "${FLARESOLVERR_ENABLED:-true}" = "true" ]; then
  # Wait for FlareSolverr to be up (up to 2 minutes)
  RETRY_COUNT=0
  until [ "$(curl -s -o /dev/null -w "%{http_code}" "$FLARESOLVERR_URL")" == "200" ] || [ $RETRY_COUNT -eq $MAX_RETRIES ]; do
    sleep 5
    RETRY_COUNT=$((RETRY_COUNT + 1))
  done

  echo "Using 'fs' tag with ID: $TAG_ID"
  curl -s -X POST "http://localhost:$PORT/api/v1/indexerproxy?apikey=$API_KEY" \
    -H "Content-Type: application/json" \
    -d '{
            "name": "FlareSolverr (NYAMS)",
            "implementation": "FlareSolverr",
            "configContract": "FlareSolverrSettings",
            "tags": ['"$TAG_ID"'],
            "fields": [
                {"name": "host", "value": "'"$FLARESOLVERR_URL"'"}
            ]
        }'
  fi

  touch "$MARKER_FILE"
  echo "Prowlarr Zero-Config Complete!"
) &
