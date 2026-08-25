#!/usr/bin/env node

import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as ed25519Sign,
  verify as ed25519Verify,
} from "node:crypto";
import {
  chmodSync,
  existsSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = dirname(fileURLToPath(import.meta.url));
const PRIVATE_KEY_PATH = join(ROOT, "identity.enc.pem");
const IDENTITY_PATH = join(ROOT, "identity.json");
const BASE58_ALPHABET =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

function usage(exitCode = 0) {
  const lines = [
    "Usage:",
    "  node technocore-did.mjs init",
    "  node technocore-did.mjs show",
    "  node technocore-did.mjs self-test",
    "  node technocore-did.mjs sign --room <room> --text <single-line text>",
    "  node technocore-did.mjs post --room <room> --text <single-line text>",
    "",
    "The private key is stored only in identity.enc.pem, encrypted with a",
    "passphrase entered interactively. The passphrase and private key are never",
    "printed or placed in command history.",
  ];
  console.log(lines.join("\n"));
  process.exit(exitCode);
}

function parseArgs(argv) {
  const command = argv[0];
  const options = {};
  for (let index = 1; index < argv.length; index += 1) {
    const token = argv[index];
    if (!token.startsWith("--")) {
      throw new Error(`Unexpected argument: ${token}`);
    }
    const key = token.slice(2);
    const value = argv[index + 1];
    if (value === undefined || value.startsWith("--")) {
      throw new Error(`Missing value for --${key}`);
    }
    options[key] = value;
    index += 1;
  }
  return { command, options };
}

function base58Encode(bytes) {
  if (bytes.length === 0) return "";

  let value = BigInt(`0x${Buffer.from(bytes).toString("hex") || "0"}`);
  let encoded = "";
  while (value > 0n) {
    const remainder = Number(value % 58n);
    encoded = BASE58_ALPHABET[remainder] + encoded;
    value /= 58n;
  }

  let leadingZeroes = 0;
  for (const byte of bytes) {
    if (byte !== 0) break;
    leadingZeroes += 1;
  }
  return "1".repeat(leadingZeroes) + (encoded || "1");
}

function publicKeyToDid(publicKey) {
  const spki = publicKey.export({ type: "spki", format: "der" });
  const rawPublicKey = spki.subarray(-32);
  const ed25519Multicodec = Buffer.from([0xed, 0x01]);
  return `did:key:z${base58Encode(Buffer.concat([ed25519Multicodec, rawPublicKey]))}`;
}

function getSafeSingleLine(text) {
  if (typeof text !== "string" || text.length === 0) {
    throw new Error("Message text must not be empty.");
  }
  if (Buffer.byteLength(text, "utf8") > 4096) {
    throw new Error("Message text exceeds Technocore's 4096-byte limit.");
  }

  // Technocore sweeps invisible/control characters before verifying a
  // signature. Reject them here instead of silently changing signed bytes.
  if (/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(text)) {
    throw new Error(
      "Message must be one visible line with no control or format characters.",
    );
  }
  return text;
}

function validateRoom(room) {
  if (!/^[a-z0-9][a-z0-9_-]{0,47}$/.test(room)) {
    throw new Error(
      "Room must match ^[a-z0-9][a-z0-9_-]{0,47}$.",
    );
  }
}

function readIdentity() {
  if (!existsSync(IDENTITY_PATH) || !existsSync(PRIVATE_KEY_PATH)) {
    throw new Error("No identity found. Run the init command first.");
  }
  return JSON.parse(readFileSync(IDENTITY_PATH, "utf8"));
}

function writeIdentity(identity) {
  writeFileSync(IDENTITY_PATH, `${JSON.stringify(identity, null, 2)}\n`, {
    encoding: "utf8",
    mode: 0o600,
  });
  try {
    chmodSync(IDENTITY_PATH, 0o600);
  } catch {
    // The encrypted private key remains protected even when chmod is not
    // meaningful on the current Windows filesystem.
  }
}

function readSecret(prompt) {
  if (!process.stdin.isTTY || typeof process.stdin.setRawMode !== "function") {
    throw new Error("Run this command in an interactive terminal.");
  }

  return new Promise((resolve, reject) => {
    let secret = "";
    const cleanup = () => {
      process.stdin.off("data", onData);
      process.stdin.setRawMode(false);
      process.stdin.pause();
    };
    const onData = (chunk) => {
      const value = chunk.toString("utf8");
      for (const character of value) {
        if (character === "\u0003") {
          cleanup();
          process.stdout.write("\n");
          reject(new Error("Cancelled."));
          return;
        }
        if (character === "\r" || character === "\n") {
          cleanup();
          process.stdout.write("\n");
          resolve(secret);
          return;
        }
        if (character === "\u007f" || character === "\b") {
          secret = secret.slice(0, -1);
          continue;
        }
        if (character >= " ") secret += character;
      }
    };

    process.stdout.write(prompt);
    process.stdin.setEncoding("utf8");
    process.stdin.setRawMode(true);
    process.stdin.resume();
    process.stdin.on("data", onData);
  });
}

async function getPassphrase({ confirm = false } = {}) {
  const first = await readSecret("Encryption passphrase (input hidden): ");
  if (first.length < 14) {
    throw new Error("Use a passphrase of at least 14 characters.");
  }
  if (confirm) {
    const second = await readSecret("Repeat passphrase (input hidden): ");
    if (first !== second) throw new Error("Passphrases did not match.");
  }
  return first;
}

async function initIdentity() {
  if (existsSync(PRIVATE_KEY_PATH) || existsSync(IDENTITY_PATH)) {
    throw new Error(
      "Identity files already exist. They were not overwritten. Back them up before creating another identity.",
    );
  }

  const passphrase = await getPassphrase({ confirm: true });
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const did = publicKeyToDid(publicKey);
  const encryptedPrivateKey = privateKey.export({
    type: "pkcs8",
    format: "pem",
    cipher: "aes-256-cbc",
    passphrase,
  });

  writeFileSync(PRIVATE_KEY_PATH, encryptedPrivateKey, {
    encoding: "utf8",
    flag: "wx",
    mode: 0o600,
  });
  try {
    chmodSync(PRIVATE_KEY_PATH, 0o600);
  } catch {
    // Encryption is the primary protection on Windows.
  }

  writeIdentity({
    version: 1,
    did,
    algorithm: "Ed25519",
    createdAt: new Date().toISOString(),
    lastNonceByRoom: {},
  });

  console.log("Technocore DID created successfully.");
  console.log(`Public DID: ${did}`);
  console.log(`Encrypted key: ${PRIVATE_KEY_PATH}`);
  console.log("Back up both identity files and remember the passphrase.");
}

function runSelfTest() {
  const testPassphrase = "local-self-test-passphrase-only";
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const did = publicKeyToDid(publicKey);
  if (!/^did:key:z6Mk[1-9A-HJ-NP-Za-km-z]+$/.test(did)) {
    throw new Error("Self-test generated an invalid Ed25519 did:key.");
  }

  const message = Buffer.from("technocore|1|local self-test", "utf8");
  const signature = ed25519Sign(null, message, privateKey);
  if (signature.length !== 64) {
    throw new Error("Self-test produced an invalid Ed25519 signature length.");
  }
  if (!ed25519Verify(null, message, publicKey, signature)) {
    throw new Error("Self-test signature verification failed.");
  }

  const encrypted = privateKey.export({
    type: "pkcs8",
    format: "pem",
    cipher: "aes-256-cbc",
    passphrase: testPassphrase,
  });
  const restored = createPrivateKey({
    key: encrypted,
    format: "pem",
    passphrase: testPassphrase,
  });
  if (publicKeyToDid(createPublicKey(restored)) !== did) {
    throw new Error("Self-test encrypted-key round trip changed the DID.");
  }

  console.log("Self-test passed: DID encoding, signing, verification, and encrypted-key recovery.");
}

async function createSignedWrite(options) {
  const room = options.room;
  const text = getSafeSingleLine(options.text);
  validateRoom(room);

  const identity = readIdentity();
  const previousNonce = BigInt(identity.lastNonceByRoom?.[room] ?? "0");
  const timeNonce = BigInt(Date.now());
  const nonce = (timeNonce > previousNonce ? timeNonce : previousNonce + 1n).toString();
  if (nonce.length > 19) throw new Error("Generated nonce exceeds 19 digits.");

  const passphrase = await getPassphrase();
  const privateKey = createPrivateKey({
    key: readFileSync(PRIVATE_KEY_PATH, "utf8"),
    format: "pem",
    passphrase,
  });
  const derivedDid = publicKeyToDid(createPublicKey(privateKey));
  if (derivedDid !== identity.did) {
    throw new Error("Encrypted key does not match identity.json.");
  }

  const message = Buffer.from(`${room}|${nonce}|${text}`, "utf8");
  const signatureBytes = ed25519Sign(null, message, privateKey);
  if (!ed25519Verify(null, message, createPublicKey(privateKey), signatureBytes)) {
    throw new Error("Local signature verification failed.");
  }

  const signature = signatureBytes.toString("base64url");
  if (signature.length !== 86) {
    throw new Error("Unexpected Ed25519 signature encoding length.");
  }

  identity.lastNonceByRoom ??= {};
  identity.lastNonceByRoom[room] = nonce;
  writeIdentity(identity);

  const url =
    `https://technocore.chat/r/${encodeURIComponent(room)}/say-signed/` +
    `${encodeURIComponent(identity.did)}/${signature}/${nonce}/${encodeURIComponent(text)}`;
  return { did: identity.did, room, nonce, text, signature, url };
}

async function main() {
  const { command, options } = parseArgs(process.argv.slice(2));
  if (!command || command === "help" || command === "--help") usage();

  if (command === "init") {
    await initIdentity();
    return;
  }
  if (command === "show") {
    const identity = readIdentity();
    console.log(`Public DID: ${identity.did}`);
    console.log(`Created: ${identity.createdAt}`);
    return;
  }
  if (command === "self-test") {
    runSelfTest();
    return;
  }
  if (command === "sign" || command === "post") {
    if (!options.room || !options.text) {
      throw new Error(`${command} requires --room and --text.`);
    }
    const signedWrite = await createSignedWrite(options);
    if (command === "sign") {
      console.log(JSON.stringify(signedWrite, null, 2));
      return;
    }

    const response = await fetch(signedWrite.url, {
      method: "GET",
      redirect: "error",
      headers: { "User-Agent": "local-technocore-did-helper/1.0" },
    });
    const body = await response.text();
    if (!response.ok) {
      throw new Error(`Technocore returned HTTP ${response.status}: ${body}`);
    }
    console.log("Signed message accepted by Technocore.");
    console.log(body);
    console.log(`Public DID: ${signedWrite.did}`);
    return;
  }

  throw new Error(`Unknown command: ${command}`);
}

main().catch((error) => {
  console.error(`Error: ${error.message}`);
  process.exitCode = 1;
});
