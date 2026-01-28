#!/bin/bash

set -e

APP_NAME="ai-coding-shield"
REPO="AI-Coding-Shield/ai-coding-shield"

# Error handling
on_error() {
    echo ""
    echo "❌ Installation failed."
    echo "Please report this issue at: https://github.com/${REPO}/issues/new"
    echo "Include your OS ($(uname -s)) and Architecture ($(uname -m)) in the report."
}
trap 'on_error' ERR

# Check if already installed
if command -v "$APP_NAME" &> /dev/null; then
    echo "$APP_NAME is already installed."
    exit 0
fi

echo "Installing $APP_NAME..."

# Method 1: Try cargo install
if command -v cargo &> /dev/null; then
    echo "Cargo found. Attempting to install via cargo..."
    if cargo install "$APP_NAME"; then
        echo "Successfully installed via cargo."
        exit 0
    else
        echo "Cargo install failed. Trying binary download..."
    fi
else
    echo "Cargo not found. Trying binary download..."
fi

# Method 2: Download binary from GitHub Releases
echo "Attempting to download latest binary from GitHub..."

# Determine OS and Architecture
OS="$(uname -s)"
ARCH="$(uname -m)"

BINARY_NAME=""

case "$OS" in
    Linux)
        if [ "$ARCH" = "x86_64" ]; then
            BINARY_NAME="ai-coding-shield-linux-amd64"
        else
            echo "Unsupported architecture for Linux: $ARCH. Only x86_64 is supported."
            exit 1
        fi
        ;;
    Darwin)
        # Available release is amd64, which works on Intel and Apple Silicon (via Rosetta)
        BINARY_NAME="ai-coding-shield-macos-amd64"
        ;;
    MINGW*|MSYS*|CYGWIN*)
        BINARY_NAME="ai-coding-shield-windows.exe"
        ;;
    *)
        echo "Unsupported OS: $OS"
        exit 1
        ;;
esac

# Get latest release URL
LATEST_RELEASE_URL="https://github.com/${REPO}/releases/latest/download/${BINARY_NAME}"

# Create a temporary directory
TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading from $LATEST_RELEASE_URL..."

if curl -L -o "$TMP_DIR/$APP_NAME" "$LATEST_RELEASE_URL"; then
    chmod +x "$TMP_DIR/$APP_NAME"
    
    # Move to a directory in PATH
    # Try /usr/local/bin first, then $HOME/.local/bin
    if [ -w /usr/local/bin ]; then
        INSTALL_DIR="/usr/local/bin"
    else
        INSTALL_DIR="$HOME/.local/bin"
        mkdir -p "$INSTALL_DIR"
        # Add to PATH if not already there (for this session)
        export PATH="$INSTALL_DIR:$PATH"
        echo "NOTE: You may need to add $INSTALL_DIR to your PATH manually."
    fi
    
    mv "$TMP_DIR/$APP_NAME" "$INSTALL_DIR/$APP_NAME"
    echo "Successfully installed to $INSTALL_DIR/$APP_NAME"
else
    echo "Failed to download binary. Please install manually."
    echo "Visit: https://github.com/${REPO}"
    exit 1
fi
