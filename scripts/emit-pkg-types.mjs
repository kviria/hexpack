import { writeFileSync } from "node:fs";
import { resolve } from "node:path";

writeFileSync(resolve("dist/esm/package.json"), '{\n  "type": "module"\n}\n', "utf8");
writeFileSync(resolve("dist/cjs/package.json"), '{\n  "type": "commonjs"\n}\n', "utf8");
