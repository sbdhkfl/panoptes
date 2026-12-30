#!/usr/bin/env node
import { main } from '../src/cli.mjs';

main(process.argv.slice(2)).then((code) => {
  process.exitCode = code ?? 0;
}).catch((err) => {
  console.error(`\n  [panoptes] error: ${err?.message || err}\n`);
  if (process.env.PANOPTES_DEBUG) console.error(err?.stack || '');
  process.exitCode = 1;
});
