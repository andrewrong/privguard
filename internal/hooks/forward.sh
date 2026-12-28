# git no longer looks into the hooks directory of the repository, so this runs
# the hook of the same name there: same arguments, input, output and status.
# Without a pre-push git pushes unchecked and says nothing. A commit says it:
# pre-commit also when it is refused, post-commit also with --no-verify.
case $name in
pre-commit | post-commit)
	pre_push=${0%/*}/pre-push
	if [ ! -f "$pre_push" ] || [ ! -x "$pre_push" ]; then
		echo 'privguard: warning: pushes are not checked now, the pre-push hook is missing or not executable; run: privguard doctor' >&2
	fi
	;;
esac

common=$(git rev-parse --git-common-dir 2>/dev/null) || exit 0
hook=$common/hooks/$name
if [ ! -f "$hook" ] || [ ! -x "$hook" ] || [ "$hook" -ef "$0" ]; then
	exit 0
fi
exec "$hook" "$@"
