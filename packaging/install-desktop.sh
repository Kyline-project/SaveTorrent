#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "${1:-}" == "--uninstall" ]]; then
  rm -f "$HOME/.local/bin/savetorrent" \
        "$HOME/.local/share/applications/savetorrent.desktop" \
        "$HOME/.local/share/icons/hicolor/32x32/apps/savetorrent.png" \
        "$HOME/.local/share/icons/hicolor/128x128/apps/savetorrent.png" \
        "$HOME/.local/share/icons/hicolor/256x256/apps/savetorrent.png" \
        "$HOME/.local/share/icons/hicolor/512x512/apps/savetorrent.png" \
        "$HOME/.local/share/icons/hicolor/scalable/apps/savetorrent.svg"
  command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$HOME/.local/share/applications" >/dev/null 2>&1 || true
  command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -f -t "$HOME/.local/share/icons/hicolor" >/dev/null 2>&1 || true
  echo "SaveTorrent удалён из меню приложений."
  exit 0
fi

if [[ -x "$SCRIPT_DIR/run.sh" && -x "$SCRIPT_DIR/savetorrent" ]]; then
  BIN_PATH="$SCRIPT_DIR/run.sh"
elif [[ -x "$SCRIPT_DIR/savetorrent" ]]; then
  BIN_PATH="$SCRIPT_DIR/savetorrent"
elif [[ -x "$SCRIPT_DIR/../src-tauri/target/release/savetorrent" ]]; then
  BIN_PATH="$(cd "$SCRIPT_DIR/.." && pwd)/src-tauri/target/release/savetorrent"
else
  echo "Ошибка: бинарник savetorrent не найден рядом со скриптом." >&2
  exit 1
fi

mkdir -p "$HOME/.local/bin" "$HOME/.local/share/applications"

ln -sf "$BIN_PATH" "$HOME/.local/bin/savetorrent"

install_icon() {
  local src="$1"
  local size="$2"
  if [[ -f "$src" ]]; then
    mkdir -p "$HOME/.local/share/icons/hicolor/${size}/apps"
    cp -f "$src" "$HOME/.local/share/icons/hicolor/${size}/apps/savetorrent.png"
  fi
}

ICON_DIR=""
if [[ -d "$SCRIPT_DIR/icons" ]]; then
  ICON_DIR="$SCRIPT_DIR/icons"
elif [[ -d "$SCRIPT_DIR/../src-tauri/icons" ]]; then
  ICON_DIR="$(cd "$SCRIPT_DIR/../src-tauri/icons" && pwd)"
fi

if [[ -n "$ICON_DIR" ]]; then
  install_icon "$ICON_DIR/32x32.png" "32x32"
  install_icon "$ICON_DIR/128x128.png" "128x128"
  install_icon "$ICON_DIR/128x128@2x.png" "256x256"
  install_icon "$ICON_DIR/icon.png" "512x512"
  if [[ -f "$ICON_DIR/icon.svg" ]]; then
    mkdir -p "$HOME/.local/share/icons/hicolor/scalable/apps"
    cp -f "$ICON_DIR/icon.svg" "$HOME/.local/share/icons/hicolor/scalable/apps/savetorrent.svg"
  fi
elif [[ -f "$SCRIPT_DIR/icon.png" ]]; then
  install_icon "$SCRIPT_DIR/icon.png" "128x128"
fi

DESKTOP_DEST="$HOME/.local/share/applications/savetorrent.desktop"
cat > "$DESKTOP_DEST" <<EOF
[Desktop Entry]
Type=Application
Version=1.0
Name=SaveTorrent
GenericName=Safe BitTorrent Manager
Comment=Карантинный BitTorrent-менеджер с двухэтапной антивирусной проверкой
Exec=$HOME/.local/bin/savetorrent %U
Icon=savetorrent
Terminal=false
Categories=Network;FileTransfer;Security;
Keywords=torrent;bittorrent;magnet;download;antivirus;quarantine;торрент;загрузка;
StartupWMClass=savetorrent
MimeType=application/x-bittorrent;x-scheme-handler/magnet;
EOF
chmod 644 "$DESKTOP_DEST"

if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$HOME/.local/share/applications" >/dev/null 2>&1 || true
fi

if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -f -t "$HOME/.local/share/icons/hicolor" >/dev/null 2>&1 || true
fi

echo "SaveTorrent зарегистрирован в меню приложений ($DESKTOP_DEST)."
