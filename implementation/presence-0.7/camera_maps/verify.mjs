import {readFileSync} from "node:fs";
import {verifyMapReceipt} from "../verifier-site/map-receipt.mjs";
const code = readFileSync(new URL("../verifier-site/circuits/camera-map.wasm",import.meta.url));
verifyMapReceipt(new WebAssembly.Module(code),Buffer.from(process.argv[2],"hex"),readFileSync(0));
