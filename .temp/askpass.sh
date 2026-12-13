#!/bin/sh
case "$1" in
  Username*) sed -n 's#^https://\([^:]*\):.*@github\.com.*#\1#p' "$HOME/.git-credentials" | head -1 ;;
  Password*) sed -n 's#^https://[^:]*:\([^@]*\)@github\.com.*#\1#p' "$HOME/.git-credentials" | head -1 ;;
esac
