#!/usr/bin/env bash
# Run in Azure Cloud Shell (Bash). Creates sidekick-rg with a storage account and a Flex Consumption
# Python 3.12 Function App, deploys the 6 handlers, prints the base URL to ~/sidekick-azure/base_url.
set -euo pipefail
RG=sidekick-rg; LOC=${LOC:-australiaeast}; SUF=$(date +%s | tail -c 7)
SA=sidekick${SUF}; APP=sidekick-fn-${SUF}
HERE="$(cd "$(dirname "$0")" && pwd)"; REPO="$(cd "$HERE/../.." && pwd)"; OUT=~/sidekick-azure
mkdir -p "$OUT"
az provider register --namespace Microsoft.Web --wait
az provider register --namespace Microsoft.Storage --wait
az group create -n $RG -l $LOC -o none
az storage account create -n $SA -g $RG -l $LOC --sku Standard_LRS --allow-blob-public-access false -o none
az functionapp create -g $RG -n $APP --storage-account $SA --flexconsumption-location $LOC \
   --runtime python --runtime-version 3.12 --instance-memory 2048 -o none
PKG=$(mktemp -d); cp "$HERE"/function_app.py "$HERE"/host.json "$HERE"/requirements.txt "$PKG"/
mkdir -p "$PKG/bench"; for f in __init__ _common v01_apikey_loop v03_user_enum v05_action_gate v10_zip_all s01_apikey_ct s03_user_dummy_hash; do cp "$REPO/bench/$f.py" "$PKG/bench/"; done
(cd "$PKG" && zip -qr "$OUT/app.zip" .)
az functionapp deployment source config-zip -g $RG -n $APP --src "$OUT/app.zip" --build-remote true -o none
echo "https://$(az functionapp show -g $RG -n $APP --query defaultHostName -o tsv)/api/t" | tee "$OUT/base_url"
echo "$APP" > "$OUT/app_name"
