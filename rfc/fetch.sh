#!/bin/sh
# Download the RFCs indexed in README.md from the RFC Editor, as rfcNNNN.txt.
# The texts are not kept in the repository.
set -e
cd "$(dirname "$0")"
for n in 2104 2631 3279 4492 5019 5116 5208 5246 5280 5288 5289 5480 5746 5758 5869 5915 5958 6066 6818 6960 6979 7366 7457 7465 7468 7568 7627 7748 7919 8017 8018 8422 8446 8448 8996 9155 9325 9525 ; do
  [ -f "rfc$n.txt" ] || curl -sSf -o "rfc$n.txt" "https://www.rfc-editor.org/rfc/rfc$n.txt"
done
