#!/usr/bin/env node
/**
 * `kytin` Executable CLI Entrypoint (`bin.ts`).
 */

import { runKytinCli } from './index.js';

const exitCode = await runKytinCli(process.argv.slice(2));
process.exitCode = exitCode;
