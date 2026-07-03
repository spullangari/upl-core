#!/usr/bin/env bash
# Run this from the repo root (where Cargo.toml lives) AFTER copying the
# fixed .gitignore into place. It untracks the committed target/ build
# artifacts without deleting your local build cache.
set -euo pipefail

if [ ! -f Cargo.toml ]; then
  echo "Run this from the repo root (Cargo.toml not found here)." >&2
  exit 1
fi

git rm -r --cached target > /dev/null
git add .gitignore
git commit -m "Stop tracking target/ build artifacts; add .gitignore"

echo "Done. target/ is now untracked going forward."
echo
echo "Note: this only stops future tracking -- the ~700 old build-artifact"
echo "blobs still exist in your git history/.git size. To fully purge them:"
echo "  git filter-repo --path target --invert-paths     # preferred, or"
echo "  bfg --delete-folders target                       # BFG Repo-Cleaner"
echo "Either rewrites history, so coordinate with anyone else with a clone."
