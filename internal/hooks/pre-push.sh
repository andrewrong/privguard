# Checks what is about to be pushed, then runs the pre-push of the repository,
# which git no longer looks for. Both get the whole input; both have to agree.
# Whatever goes wrong refuses the push.
refuse() {
	printf 'privguard: push refused: %s\n' "$@" >&2
	exit 1
}
reinstall='if privguard was moved or is damaged, install it again and run its command: privguard install'

[ -f "$program" ] && [ -x "$program" ] ||
	refuse "the privguard program is missing or not executable: $program" "$reinstall"
input=$(mktemp "${TMPDIR:-/tmp}/privguard-push.XXXXXX") ||
	refuse "no temporary file can be made; check that TMPDIR (or /tmp) is a writable directory"
trap 'rm -f "$input"' EXIT
trap 'exit 1' HUP INT PIPE TERM
cat >"$input" ||
	refuse "the temporary file cannot be written; check the free space of TMPDIR (or /tmp)"

# privguard does not read the git configuration of the user (safe.directory), so
# it is told which repository git is using.
git_dir=$(git rev-parse --absolute-git-dir) ||
	refuse "the repository cannot be found, the reason is above"
GIT_DIR=$git_dir "$program" check-push --home "$home" -- "$@" <"$input"
status=$?
case $status in
0) ;;
1) exit 1 ;; # the findings are printed
2) refuse "the check could not be done, the reason is above; the config directory is $home" ;;
*) refuse "privguard ended unexpectedly with status $status" "$reinstall" ;;
esac

common=$(git rev-parse --git-common-dir) ||
	refuse "the repository's own hooks cannot be found, the reason is above"
hook=$common/hooks/pre-push
if [ ! -f "$hook" ] || [ ! -x "$hook" ] || [ "$hook" -ef "$0" ]; then
	exit 0
fi
"$hook" "$@" <"$input"
