#!/usr/bin/env bash
set -euo pipefail
umask 077

for command in git uvx; do
  if ! command -v "$command" >/dev/null 2>&1; then
    printf 'Install %s before running this trial.\n' "$command" >&2
    exit 1
  fi
done

trial_dir=$(mktemp -d -t notari-scope.XXXXXXXX)
printf 'Trial files will stay in %s\n' "$trial_dir"
export NOTARI_HOME="$trial_dir/state"
export NOTARI_REPO_ID=trial/scope-demo
unset NOTARI_CONFIG NOTARI_LOG NOTARI_KEY NOTARI_BASE_SHA NOTARI_GATE_KEY NOTARI_GATE_PUBKEYS
while IFS= read -r git_variable; do
  unset "$git_variable"
done < <(git rev-parse --local-env-vars)
unset GIT_CONFIG_COUNT GIT_CONFIG_PARAMETERS
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1

notari() {
  uvx notari@0.7.0 "$@"
}

git init -q -b main --template= "$trial_dir/repo"
cd "$trial_dir/repo"
git config user.name 'Notari scope trial'
git config user.email 'notari-trial@example.invalid'
git config commit.gpgsign false

notari init > "$trial_dir/setup.txt"
git check-ignore -q .notari/keys/approver.pem
git check-ignore -q .notari/keys/gate.pem
git add .gitignore .github/workflows/notari-change-control.yml \
  .notari/perimeter.json .notari/perimeter.sig .notari/approvers/human.pub
git commit -qm 'Set up the signed boundary'

notari begin 'Update the welcome banner' --scope 'src/ui/**' \
  --key .notari/keys/approver.pem --repo "$NOTARI_REPO_ID" --expires-in 1 \
  > "$trial_dir/approval.txt"
git add .notari/contract.json .notari/contract.sig
git commit -qm 'Approve the banner task'
NOTARI_APPROVER_PUBKEYS=$(cat .notari/keys/approver.pub)
export NOTARI_APPROVER_PUBKEYS

git switch -qc candidate
mkdir -p src/ui notes
printf 'Welcome!\n' > src/ui/banner.txt
printf 'An edit outside the task.\n' > notes/demo.txt
git add src/ui/banner.txt notes/demo.txt
git commit -qm 'Add banner and out-of-scope note'

check_scope() {
  notari verify --strict --sign-key .notari/keys/gate.pem \
    --passport-dir "$trial_dir/$1" --no-open --json
}

verify_passport() {
  notari verify-passport "$trial_dir/$1/passport.json" \
    --gate-key .notari/keys/gate.pub --head-sha "$(git rev-parse HEAD)"
}

block_status=0
check_scope blocked > "$trial_dir/blocked.json" || block_status=$?
if [ "$block_status" -ne 1 ] ||
   ! grep -Eq '"verdict"[[:space:]]*:[[:space:]]*"BLOCK"' "$trial_dir/blocked.json" ||
   ! grep -Fq 'changed outside the approved scope' "$trial_dir/blocked.json"; then
  printf 'Expected an out-of-scope BLOCK. See %s/blocked.json\n' "$trial_dir" >&2
  exit 1
fi
printf '\nnotes/demo.txt is outside src/ui/**.\n'
verify_passport blocked

git rm -q notes/demo.txt
git commit -qm 'Remove the out-of-scope note'
check_scope passed > "$trial_dir/passed.json"
if ! grep -Eq '"verdict"[[:space:]]*:[[:space:]]*"PASS"' "$trial_dir/passed.json"; then
  printf 'Expected PASS. See %s/passed.json\n' "$trial_dir" >&2
  exit 1
fi
printf '\nThe corrected commit stays inside src/ui/**.\n'
verify_passport passed
printf '\nBoth signed passports are in %s/{blocked,passed}/.\n' "$trial_dir"
