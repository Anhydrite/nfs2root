#!/usr/bin/env bash
# tf_adj_batch.sh -- TF-3 battery. One fresh boot (reset inst-4) per form.
# usage: ./experiments/tf_adj_batch.sh <inst> <prefix> <phase: rate|det>
set -u
INST=${1:-4}; PFX=${2:-B}; PHASE=${3:-rate}
cd "$(dirname "$0")/.." || exit 1
ANCH="--anchors 0xde0,0x6c0,0x60"
run() { local tag=$1; shift
        echo "=== $(date -u +%H:%M:%S) BOOT $PHASE$tag"
        ./experiments/tf_adj_drive.sh "$INST" "$PFX$PHASE$tag" reset -- \
            "$@" --tag "$PFX$PHASE$tag" || echo "!!! $tag FAILED"; }
if [ "$PHASE" = rate ]; then
  ARM="--arm 0"
  run _F1_nofill   --form F1_nofill   --rounds 100 $ARM
  run _F2_fill96   --form F2_fill96   --rounds 100 --fill 400 --align96 1 $ARM
  run _F3_pre48    --form F3_pre48    --rounds 100 --prespray 48 --fill 400 --align96 1 $ARM
  run _F4_zf5      --form F4_zf5      --rounds 100 --fill 400 --align96 1 --guard 1 --sac 1 $ARM
  run _F5_sac      --form F5_sac      --rounds 100 --fill 400 --align96 1 --sac 1 $ARM
  run _F6_shuttle  --form F6_shuttle  --rounds 100 --fill 400 --align96 1 --shuttle 3,2 $ARM
  run _F7_authgi   --form F7_authgi   --rounds 100 --fill 400 --align64gi 1 --align96 1 --authgi 1 $ARM
  run _F8_nofill_a --form F8_nofill_a --rounds 100 --align96 1 $ARM
else
  # detection sweep: arm all three anchors on the saturated form
  run _D1_de0   --form D1_de0   --rounds 100 --align96 1 $ANCH
  run _D2_fill  --form D2_fill  --rounds 100 --fill 400 --align96 1 $ANCH
  run _D3_sac   --form D3_sac   --rounds 100 --fill 400 --align96 1 --sac 1 $ANCH
fi
echo "=== $(date -u +%H:%M:%S) BATTERY $PHASE DONE"
