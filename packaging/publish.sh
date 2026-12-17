#!/usr/bin/env bash
# Publish only the three production bundles audited by this workflow run.
set -euo pipefail

[[ $GITHUB_EVENT_NAME == push && $(git rev-parse HEAD) == "$GITHUB_SHA" ]]
if [[ $GITHUB_REF == refs/heads/develop ]]; then
    label=development
else
    label=$(cat VERSION)
    [[ $BUILD_VERSION == "$label" && $GITHUB_REF == "refs/tags/v$label" ]]
    git merge-base --is-ancestor HEAD origin/main
fi

assets=()
for target in android linux termux; do
    dir="artifacts/$target"
    gh run download "$GITHUB_RUN_ID" -n "shroot-$target-arm64-$GITHUB_SHA" -D "$dir"
    name="shroot-$label-$target-aarch64.tar.gz"
    if [[ $target == termux ]]; then name=shroot-termux-aarch64.deb; fi
    (
        cd "$dir"
        printf 'commit=%s\nrun=%s\n' "$GITHUB_SHA" "$GITHUB_RUN_ID" | cmp - BUILD.txt
        sha256sum "$name" | cmp - "$name.sha256"
    )
    assets+=("$dir/$name" "$dir/$name.sha256")
done

if [[ $label != development ]]; then
    gh release create "v$label" --verify-tag --generate-notes "${assets[@]}"
    exit 0
fi

# An old run can be manually retried after develop has advanced.
head=$(git ls-remote --exit-code origin "$GITHUB_REF")
if [[ ${head%%[[:space:]]*} != "$GITHUB_SHA" ]]; then
    echo "Skipping superseded development build $GITHUB_SHA"
    exit 0
fi

url="$GITHUB_SERVER_URL/$GITHUB_REPOSITORY"
notes="Rolling build from [develop]($url/commit/$GITHUB_SHA). For stable packages use the [latest release]($url/releases/latest).

- Version: \`$BUILD_VERSION\`
- Commit: [\`${GITHUB_SHA:0:7}\`]($url/commit/$GITHUB_SHA)
- CI: [run $GITHUB_RUN_NUMBER]($url/actions/runs/$GITHUB_RUN_ID)"
printf 'version=%s\ncommit=%s\nrun=%s\n' "$BUILD_VERSION" "$GITHUB_SHA" "$GITHUB_RUN_ID" > artifacts/BUILD.txt
assets+=(artifacts/BUILD.txt)
options=(--title "Shroot development build" --prerelease --latest=false --notes "$notes")
old=$(git tag -l development --format='%(objectname)')
git push --force-with-lease="refs/tags/development:$old" origin "$GITHUB_SHA:refs/tags/development"
if gh release view development >/dev/null 2>&1; then
    gh release upload development "${assets[@]}" --clobber
    gh release edit development "${options[@]}"
else
    gh release create development --verify-tag "${options[@]}" "${assets[@]}"
fi
