import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { neon } from "@neondatabase/serverless";

if (existsSync(".env")) process.loadEnvFile(".env");

const url = (process.env.DATABASE_URL_UNPOOLED || process.env.DATABASE_URL || "").trim();
if (!url) {
  console.error("Missing DATABASE_URL_UNPOOLED or DATABASE_URL");
  process.exit(1);
}

const schemaPath = resolve(process.cwd(), "db/schema.sql");
const schemaSql = readFileSync(schemaPath, "utf-8");

/**
 * Split a SQL script into statements while respecting comments, quoted
 * strings, and PostgreSQL dollar-quoted function bodies.
 */
export function splitSqlStatements(sql: string): string[] {
  const statements: string[] = [];
  let current = "";
  let i = 0;

  while (i < sql.length) {
    const char = sql[i]!;
    const next = sql[i + 1];

    // Line comment
    if (char === "-" && next === "-") {
      const newline = sql.indexOf("\n", i + 2);
      const end = newline === -1 ? sql.length : newline + 1;
      current += sql.slice(i, end);
      i = end;
      continue;
    }

    // Block comment
    if (char === "/" && next === "*") {
      const close = sql.indexOf("*/", i + 2);
      const end = close === -1 ? sql.length : close + 2;
      current += sql.slice(i, end);
      i = end;
      continue;
    }

    // Single-quoted string / double-quoted identifier
    if (char === "'" || char === '"') {
      const quote = char;
      let j = i + 1;
      while (j < sql.length) {
        if (sql[j] === quote) {
          if (sql[j + 1] === quote) {
            j += 2;
            continue;
          }
          j += 1;
          break;
        }
        if (sql[j] === "\\" && quote === "'") j += 2;
        else j += 1;
      }
      current += sql.slice(i, j);
      i = j;
      continue;
    }

    // Dollar-quoted body (e.g. $$ ... $$ or $tag$ ... $tag$)
    if (char === "$") {
      const tagMatch = sql.slice(i).match(/^\$[A-Za-z_0-9]*\$/);
      if (tagMatch) {
        const tag = tagMatch[0];
        const close = sql.indexOf(tag, i + tag.length);
        const end = close === -1 ? sql.length : close + tag.length;
        current += sql.slice(i, end);
        i = end;
        continue;
      }
    }

    if (char === ";") {
      const trimmed = current.trim();
      if (trimmed) statements.push(trimmed);
      current = "";
      i += 1;
      continue;
    }

    current += char;
    i += 1;
  }

  const tail = current.trim();
  if (tail) statements.push(tail);

  return statements;
}

const sql = neon(url);
const statements = splitSqlStatements(schemaSql);

console.log(`Applying ${statements.length} statements from db/schema.sql...`);
for (const statement of statements) {
  await sql.query(statement);
}
console.log("Schema applied successfully.");
