# Build the frontend bundles of a source tree extracted by the comparison tools (sourced by
# tools/compare/*.sh and tools/ui-check/ui-check.sh): build_frontend TREE ROOT.
#
# Revisions before the Vite build (no package.json) need nothing. The tree reuses ROOT's
# node_modules (symlink) when both lock files are identical, else gets its own `npm ci`.
build_frontend() {
    local tree=$1 root=$2
    [ -f "$tree/package.json" ] || return 0
    rm -rf "$tree/node_modules"
    if [ -d "$root/node_modules" ] && cmp -s "$tree/package-lock.json" "$root/package-lock.json"; then
        ln -s "$root/node_modules" "$tree/node_modules"
    else
        npm ci --prefix "$tree" --no-audit --no-fund --loglevel=error || return 1
    fi
    if ! npm run --prefix "$tree" build > "$tree/frontend-build.log" 2>&1; then
        echo "frontend build failed in $tree:"; cat "$tree/frontend-build.log"; return 1
    fi
}
