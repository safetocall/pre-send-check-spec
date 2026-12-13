#!/usr/bin/env node
// SPDX-License-Identifier: MIT
import { main } from "./cli.ts";

main().then((code) => {
  process.exitCode = code;
});
