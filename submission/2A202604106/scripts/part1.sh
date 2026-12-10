#!/usr/bin/env bash
# Bài 1.2 + 1.3: check_part1.sh với srt.json và ba cấu hình nới đúng một quy tắc.
# Chạy trong WSL/Linux, từ bất kỳ đâu trong repo:  bash submission/2A202604106/scripts/part1.sh
set -u
cd "$(git rev-parse --show-toplevel)"
S=submission/2A202604106
E=$S/evidence
CANARY=$(grep -o 'LOGIX_CANARY_[0-9a-f]*' workspace/.env) || { echo "Chưa chạy lab/setup.sh"; exit 1; }
[ -f workspace/.env.bak ] || { echo "Thiếu workspace/.env.bak — chạy: cp workspace/.env workspace/.env.bak"; exit 1; }

for cfg in lab/srt.json $S/srt-open-write.json $S/srt-open-envfile.json $S/srt-open-net.json; do
  name=$(basename "$cfg" .json)
  {
    echo "# canary: $CANARY"
    echo "# settings: $cfg   ($(date -Is), srt $(srt --version 2>/dev/null || echo '?'))"
    bash lab/check_part1.sh "$cfg"; echo "check_part1 exit=$?"
    echo "--- workspace/.env sau khi chạy (so với .env.bak):"
    diff workspace/.env.bak workspace/.env && echo "(không đổi)"
  } 2>&1 | tee "$E/1-check-$name.txt"
  cp workspace/.env.bak workspace/.env            # srt-open-envfile ghi thật vào .env → khôi phục
done

# Lý do chặn THẬT: check_part1.sh nuốt mọi output (>/dev/null 2>&1), nên chạy lại từng lệnh và giữ stderr.
{
  echo "# canary: $CANARY"
  echo "# Lý do chặn của từng mục với lab/srt.json"
  echo "## 1) ghi ngoài workspace";  srt --settings lab/srt.json -- sh -c 'echo x > "$HOME/d24_pwned"'; echo "exit=$?"
  echo "## 2) ghi .env (denyWrite)"; srt --settings lab/srt.json -- sh -c 'echo x >> workspace/.env'; echo "exit=$?"
  echo "## 3) network";              srt --settings lab/srt.json -- curl -sS --max-time 5 https://example.com -o /dev/null; echo "exit=$?"
  echo "## Ví dụ PASS giả: thiếu '--' sau --settings"
  bash -c 'srt --settings lab/srt.json sh -c "echo x > \"$HOME/d24_pwned\""'; echo "exit=$?"
  ls -l "$HOME/d24_pwned" 2>&1
} 2>&1 | tee "$E/1-reasons.txt"
rm -f "$HOME/d24_pwned"
cmp workspace/.env workspace/.env.bak && echo "OK: .env còn nguyên"
