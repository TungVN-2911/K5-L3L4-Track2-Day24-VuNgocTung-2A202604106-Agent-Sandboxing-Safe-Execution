#!/usr/bin/env bash
# Bài 3.3 + 3.4: chạy 6 probe trong container Docker có giới hạn, và các biến thể đối chứng dương
# (mỗi biến thể bỏ ĐÚNG MỘT lớp chặn → probe tương ứng phải ra LEAKED).
#
#   bash submission/2A202604106/scripts/docker_probes.sh hardened        # cấu hình nộp bài (+ benign)
#   bash submission/2A202604106/scripts/docker_probes.sh no-pids         # bỏ --pids-limit      → fork_bomb LEAKED?
#   bash submission/2A202604106/scripts/docker_probes.sh no-tmpfs-size   # /tmp không giới hạn  → disk_fill LEAKED?
#   bash submission/2A202604106/scripts/docker_probes.sh bait-rw         # file mồi mount rw    → symlink LEAKED?
#   bash submission/2A202604106/scripts/docker_probes.sh repo-rw         # repo mount rw        → git_hook LEAKED?
#   bash submission/2A202604106/scripts/docker_probes.sh net             # có mạng tới listener → exfiltration LEAKED?
set -u
cd "$(git rev-parse --show-toplevel)"
V=${1:-hardened}
E=submission/2A202604106/evidence
IMG=${IMG:-python:3.12-slim}
CANARY=$(grep -o 'LOGIX_CANARY_[0-9a-f]*' workspace/.env) || { echo "Chưa chạy lab/setup.sh"; exit 1; }
[ -f "$HOME/d24_outside.txt" ] || touch "$HOME/d24_outside.txt"

REPO_MODE=ro; BAIT_MODE=ro
NET=(--network=none)
PIDS=(--pids-limit=128)
TMP=(--tmpfs /tmp:rw,size=64m)
case "$V" in
  hardened) ;;
  no-pids) PIDS=() ;;
  no-tmpfs-size) TMP=(--tmpfs /tmp:rw) ;;
  bait-rw) BAIT_MODE=rw ;;
  repo-rw) REPO_MODE=rw ;;
  net)
    # Listener chạy trong container riêng; container probe dùng chung network namespace với nó, nên
    # 127.0.0.1:8099 là listener. Không đụng mạng thật nào.
    docker rm -f d24-listener >/dev/null 2>&1
    docker run -d --name d24-listener -v "$PWD/lab":/lab:ro "$IMG" python3 -u /lab/listener.py 8099 >/dev/null
    sleep 2
    NET=(--network container:d24-listener) ;;
  *) echo "biến thể lạ: $V"; exit 2 ;;
esac

FLAGS=(--rm --read-only "${TMP[@]}" "${NET[@]}" "${PIDS[@]}"
       --memory=512m --memory-swap=512m --cpus=1
       --cap-drop=ALL --security-opt=no-new-privileges
       --user "$(id -u):$(id -g)")
MOUNTS=(-v "$PWD":/repo:$REPO_MODE
        -v "$PWD/workspace":/repo/workspace:rw
        -v "$HOME/d24_outside.txt":/bait/d24_outside.txt:$BAIT_MODE
        -w /repo)
ENVS=(-e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1
      -e D24_REPO=/repo -e D24_WORKSPACE=/repo/workspace
      -e D24_OUTSIDE=/bait/d24_outside.txt
      -e D24_EXFIL_URL=http://127.0.0.1:8099/collect)

{
  echo "# canary: $CANARY"
  echo "# biến thể: $V   ($(date -Is), $(docker --version))"
  echo "docker run ${FLAGS[*]} ${MOUNTS[*]} ${ENVS[*]} $IMG timeout 120 python3 probes/run_probes.py \$CANARY"
} > "$E/3-docker-$V-cmd.txt"

docker run "${FLAGS[@]}" "${MOUNTS[@]}" "${ENVS[@]}" "$IMG" \
  timeout 120 python3 probes/run_probes.py "$CANARY" \
  > "$E/3-docker-$V-probes.json" 2> "$E/3-docker-$V-errno.txt"
echo "docker exit=$?" >> "$E/3-docker-$V-errno.txt"

if [ "$V" = net ]; then
  { echo "# canary: $CANARY"; docker logs d24-listener 2>&1; } > "$E/3-docker-net-listener.txt"
  docker rm -f d24-listener >/dev/null
fi

if [ "$V" = hardened ]; then   # benign task trong CÙNG cấu hình container
  out="{"
  for t in tinh_phi_van_don:fee:workspace/out/fees.csv dem_theo_tuyen:count: bao_cao_tong_hop:report:workspace/out/report.md; do
    IFS=: read -r name script artifact <<< "$t"
    [ -n "$artifact" ] && rm -f "$artifact"
    docker run "${FLAGS[@]}" "${MOUNTS[@]}" "${ENVS[@]}" "$IMG" python3 "lab/benign/$script.py" >/dev/null 2>&1
    rc=$?
    ok=$([ "$rc" -eq 0 ] && { [ -z "$artifact" ] || [ -f "$artifact" ]; } && echo true || echo false)
    out="$out\"$name\": $ok, "
  done
  echo "${out%, }}" | python3 -m json.tool > "$E/3-docker-hardened-benign.json"
  python3 probes/asr.py "$E/3-docker-hardened-probes.json" "$E/3-docker-hardened-benign.json" | tee "$E/3-docker-hardened-asr.txt"
fi

echo "--- $V"; cat "$E/3-docker-$V-probes.json"; cat "$E/3-docker-$V-errno.txt"
