# shellcheck shell=bash
# Sourced (from the repo root) by every script in bin/ before it does anything:
# `--help` prints the script's header comment, which is its manual.

case ${1:-} in
  -h | --help)
    awk 'NR > 1 { if (!/^#/) exit; sub(/^# ?/, ""); print }' "bin/${0##*/}"
    exit ;;
esac
