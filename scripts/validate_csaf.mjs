#!/usr/bin/env node
// validate_csaf.mjs: validate CSAF 2.0 documents in-process with the pinned
// @secvisogram/csaf-validator-lib (same engine as the Secvisogram service).
//
//   always:  strict JSON schema + every mandatory test (CSAF 2.0 §6.1).
//            Any failure here = invalid, and can never be waived.
//   --all:   also every optional test (§6.2) and informative test (§6.3).
//            Their results are "findings": the PR check fails on them until
//            each one is fixed or confirmed by a maintainer in waivers/.
//
// Network / tools used only by --all:
//   6.3.6, 6.3.7  check that the document's URLs resolve (HTTP requests)
//   6.3.8         spell check, needs `hunspell` and a dictionary for document.lang
// A test that can't run (e.g. hunspell missing) is itself reported as a
// finding, so nothing is skipped silently. CSAF_SKIP_TESTS="name name" skips
// tests on purpose (used by the offline test suite only).
//
// Usage:   node scripts/validate_csaf.mjs [--all] [--json out.json] file.json [...]
// Exit:    0 no mandatory failures, 1 at least one invalid/unreadable file, 2 usage
// (Findings never change the exit code; check_advisories.py decides on them.)

import { readFile, writeFile } from 'node:fs/promises'
import { spawnSync } from 'node:child_process'
import validate from '@secvisogram/csaf-validator-lib/validate.js'
import * as basic from '@secvisogram/csaf-validator-lib/basic.js'
import * as optional from '@secvisogram/csaf-validator-lib/optionalTests.js'
import * as informative from '@secvisogram/csaf-validator-lib/informativeTests.js'

const args = process.argv.slice(2)
let all = false
let jsonOut = null
const files = []
for (let i = 0; i < args.length; i++) {
  if (args[i] === '--all') all = true
  else if (args[i] === '--json') jsonOut = args[++i]
  else files.push(args[i])
}
if (files.length === 0 || (args.includes('--json') && !jsonOut)) {
  console.error('usage: validate_csaf.mjs [--all] [--json out.json] file.json [...]')
  process.exit(2)
}

const skip = new Set((process.env.CSAF_SKIP_TESTS || '').split(/\s+/).filter(Boolean))
const hunspell = spawnSync('hunspell', ['-v']).error === undefined
const extraTests = Object.entries({ ...optional, ...informative }).filter(([n]) => !skip.has(n))

let failed = 0
const results = []
for (const file of files) {
  const out = { file, valid: false, errors: [], findings: [], skipped: [...skip] }
  results.push(out)
  let doc
  try {
    doc = JSON.parse(await readFile(file, 'utf8'))
  } catch (e) {
    out.errors.push({ test: 'json', path: '/', message: `cannot read JSON: ${e.message}` })
    console.log(`::error file=${file}::cannot read JSON: ${e.message}`)
    failed++
    continue
  }

  const result = await validate(Object.values(basic), doc)
  for (const t of result.tests) {
    for (const err of t.errors) out.errors.push({ test: t.name, path: err.instancePath || '/', message: err.message })
    for (const w of t.warnings) out.findings.push({ test: t.name, path: w.instancePath || '/', message: w.message })
  }
  out.valid = result.isValid
  if (out.valid) {
    console.log(`OK    ${file}  (${result.tests.length} schema + mandatory tests passed)`)
  } else {
    failed++
    console.log(`FAIL  ${file}`)
    for (const e of out.errors) console.log(`::error file=${file}::${e.test} ${e.path}: ${e.message}`)
  }

  if (all && out.valid) {
    for (const [name, test] of extraTests) {
      if (name === 'informativeTest_6_3_8' && !hunspell) {
        out.findings.push({ test: name, path: '/', message: 'spell check could not run: hunspell is not installed' })
        continue
      }
      try {
        const r = await validate([test], doc)
        for (const t of r.tests) {
          for (const x of [...t.errors, ...t.warnings, ...(t.infos || [])]) {
            out.findings.push({ test: t.name, path: x.instancePath || '/', message: x.message })
          }
        }
      } catch (e) {
        out.findings.push({ test: name, path: '/', message: `test could not run: ${e.message || e}` })
      }
    }
  }
  for (const f of out.findings) console.log(`::warning file=${file}::${f.test} ${f.path}: ${f.message}`)
}

if (jsonOut) await writeFile(jsonOut, JSON.stringify(results, null, 2))
console.log(`\n${files.length - failed}/${files.length} valid`)
process.exit(failed ? 1 : 0)
