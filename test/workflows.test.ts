import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const WORKFLOWS_DIR = join(process.cwd(), ".github", "workflows");
const workflowFiles = readdirSync(WORKFLOWS_DIR)
  .filter((name) => name.endsWith(".yml") || name.endsWith(".yaml"))
  .sort();

const PINNED_ACTION_RE = /^[^@]+@[0-9a-f]{40}(?:\s+#.*)?$/;

describe("GitHub Actions workflows security hygiene", () => {
  it("finds at least one workflow file", () => {
    expect(workflowFiles.length).toBeGreaterThan(0);
  });

  for (const file of workflowFiles) {
    const content = readFileSync(join(WORKFLOWS_DIR, file), "utf8");
    const lines = content.split(/\r?\n/);

    it(`${file}: pins all external actions to full 40-char commit SHAs`, () => {
      const usesTargets = lines
        .map((line) => line.match(/^\s*-?\s*uses:\s*(.+)$/)?.[1]?.trim())
        .filter((value): value is string => Boolean(value));

      expect(usesTargets.length).toBeGreaterThan(0);
      for (const target of usesTargets) {
        if (target.startsWith("./") || target.startsWith("docker://")) {
          continue;
        }
        expect(target, `unpinned action in ${file}: ${target}`).toMatch(PINNED_ACTION_RE);
      }
    });

    it(`${file}: declares explicit permissions and job timeout-minutes`, () => {
      expect(content).toMatch(/^permissions:/m);
      expect(content).toMatch(/^\s+timeout-minutes:\s*\d+/m);
    });

    it(`${file}: avoids github.event.* interpolation in run steps and toJSON(secrets)`, () => {
      expect(content).not.toMatch(/toJSON\(\s*secrets\s*\)/i);

      let inRunBlock = false;
      let runIndent = 0;
      for (const line of lines) {
        const singleLineRun = line.match(/^(\s*)-?\s*run:\s*(.+)$/);
        if (singleLineRun) {
          const indent = singleLineRun[1]?.length ?? 0;
          const body = singleLineRun[2] ?? "";
          if (body === "|" || body === ">") {
            inRunBlock = true;
            runIndent = indent;
          } else {
            expect(body).not.toMatch(/\$\{\{\s*github\.event\./);
            inRunBlock = false;
          }
          continue;
        }

        if (inRunBlock) {
          const trimmed = line.trim();
          if (trimmed.length > 0) {
            const indent = line.match(/^(\s*)/)?.[1]?.length ?? 0;
            if (indent <= runIndent) {
              inRunBlock = false;
            } else {
              expect(line).not.toMatch(/\$\{\{\s*github\.event\./);
            }
          }
        }
      }
    });
  }
});
