# git no longer looks into the hooks directory of the repository, so this runs
# the hook of the same name there: same arguments, input, output and status.
common=$(git rev-parse --git-common-dir 2>/dev/null) || exit 0
hook=$common/hooks/$name
if [ ! -f "$hook" ] || [ ! -x "$hook" ] || [ "$hook" -ef "$0" ]; then
	exit 0
fi
exec "$hook" "$@"
