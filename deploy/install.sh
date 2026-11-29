#!/usr/bin/env bash
# Install WiFi Capture Console on a Raspberry Pi 5 (Kali/Debian based).
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "Installing system packages..."
sudo apt update
sudo apt install -y aircrack-ng tshark tmux iw wireless-tools ethtool python3-venv python3-pip

if [ ! -f "$PROJECT_DIR/config.json" ]; then
  cp "$PROJECT_DIR/config.example.json" "$PROJECT_DIR/config.json"
fi

echo "Creating Python virtual environment..."
python3 -m venv "$PROJECT_DIR/.venv"
"$PROJECT_DIR/.venv/bin/pip" install --upgrade pip
"$PROJECT_DIR/.venv/bin/pip" install -r "$PROJECT_DIR/requirements.txt"

echo "Installing systemd service..."
sudo sed "s|__PROJECT_DIR__|$PROJECT_DIR|g" \
  "$PROJECT_DIR/deploy/wifi-capture.service" \
  | sudo tee /etc/systemd/system/wifi-capture.service > /dev/null
sudo systemctl daemon-reload
sudo systemctl enable --now wifi-capture.service

echo
echo "Done. Check status with: sudo systemctl status wifi-capture"
echo "From your main PC, connect by shell and forward the UI:"
echo "  ssh -L 5000:127.0.0.1:5000 pi@<pi-address>"
echo "Then open http://127.0.0.1:5000 in your browser."
