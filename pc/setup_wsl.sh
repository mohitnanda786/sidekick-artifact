#!/usr/bin/env bash
# One-time setup inside WSL2 (Ubuntu). Creates ~/sidekick-venv with everything SideKick needs.
set -euo pipefail
sudo apt-get update
sudo apt-get install -y python3-venv python3-pip rsync
python3 -m venv "$HOME/sidekick-venv"
source "$HOME/sidekick-venv/bin/activate"
pip install --upgrade pip
pip install atheris crosshair-tool numpy scipy matplotlib boto3 requests
python3 -c "import atheris, crosshair, scipy, boto3, requests; print('SideKick environment OK')"
echo "CPU cores: $(nproc)   RAM: $(free -g | awk '/Mem:/{print $2}') GB"
