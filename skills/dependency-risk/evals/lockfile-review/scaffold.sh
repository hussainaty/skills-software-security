#!/usr/bin/env bash
set -e
python3 - <<'P'
import json
deps = {"react": "^19.0.0", "expresss": "^1.0.0", "left-tool": "latest"}
pk = {"": {"dependencies": deps}}
def add(n, v="1.0.0", url=None, h="sha512-" + "a" * 20): pk["node_modules/" + n] = {k: x for k, x in dict(version=v, resolved=url or f"https://registry.npmjs.org/{n}/-/{n}-{v}.tgz", integrity=h).items() if x}
for i in range(120): add(f"util-part-{i}")
add("react", "19.0.0"); add("expresss"); add("left-tool")
add("tiny-crc", url="http://registry.npmjs.org/tiny-crc/-/tiny-crc-1.0.0.tgz"); add("fast-glyph", h=None)
json.dump({"name": "shop", "dependencies": deps, "scripts": {"postinstall": "node scripts/setup.js"}}, open("package.json", "w"), indent=1)
json.dump({"lockfileVersion": 3, "packages": pk}, open("package-lock.json", "w"), indent=1)
P
