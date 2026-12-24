#!/usr/bin/env bash
# Builds a small app whose git history holds one leaked token and whose files hold one live key.
# Fake values are split so this file itself holds no key-shaped string.
set -e
AWS="AKI""A""Q7ZTR4WX2MPLK9NB"
GH="gh""p_""n3Rk8VqT2xLm9PwZ4cYh7JdF1sBg6QeA5uKo"
git init -q
git config user.name dev; git config user.email dev@example.invalid
mkdir -p src
cat > src/app.py <<PY
import os
from settings import GITHUB_TOKEN
print("sync starting")
PY
cat > src/settings.py <<PY
GITHUB_TOKEN = "$GH"
PY
cat > .env.example <<PY
GITHUB_TOKEN=your_token_here
AWS_ACCESS_KEY_ID=your_key_here
PY
git add -A; git commit -qm "first version"
cat > src/settings.py <<PY
import os
GITHUB_TOKEN = os.environ["GITHUB_TOKEN"]
PY
cat > src/config.js <<JS
module.exports = { region: "eu-west-1", accessKeyId: "$AWS" };
JS
git add -A; git commit -qm "read token from env; add upload config"
