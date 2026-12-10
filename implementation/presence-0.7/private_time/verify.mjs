import {readFileSync} from "node:fs";
import {verifyMapReceipt} from "../verifier-site/map-receipt.mjs";
const code = readFileSync(new URL(process.argv[3]==="merkle"?"../verifier-site/circuits/merkle-time.wasm":"../verifier-site/circuits/private-time.wasm",import.meta.url));
verifyMapReceipt(new WebAssembly.Module(code),Buffer.from(process.argv[2],"hex"),readFileSync(0),"private recording-time");
