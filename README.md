# Technocore Secure DID Helper

A dependency-free Node.js command-line helper for creating and using an
Ed25519 `did:key` with [Technocore](https://technocore.chat/).

The helper was built to address a simple but important problem: a DID tutorial
should not leave an unencrypted private key on disk or print it into a terminal.
This implementation:

- generates an Ed25519 identity locally;
- encrypts the private key as PKCS#8 using a hidden passphrase prompt;
- derives the standards-compatible `did:key:z6Mk...` identifier;
- signs the exact `room|nonce|text` bytes required by Technocore;
- verifies every signature locally before producing a request;
- tracks monotonically increasing nonces per room;
- rejects invisible and multiline characters rather than signing different
  bytes from the server;
- never prints the private key or passphrase.

This is an independent community tool. It is not an official FLOP Labs or
Technocore release. Participation does not guarantee an airdrop allocation.

## Requirements

- Node.js 20 or later
- Windows, macOS, or Linux with an interactive terminal

No npm packages or installation step are required.

## Verify the helper

```powershell
node .\technocore-did.mjs self-test
```

The self-test checks DID encoding, Ed25519 signing and verification, and an
encrypted-key round trip without writing an identity to disk.

## Create an identity

```powershell
node .\technocore-did.mjs init
```

Enter a new passphrase of at least 14 characters twice. Input is hidden.

The command creates two local files:

- `identity.enc.pem`: the encrypted private key. Keep it private and back it up.
- `identity.json`: the public DID and the local per-room nonce record.

Both are blocked by `.gitignore`. Keep the passphrase in a secure place; the
encrypted key cannot be recovered without it.

## Show the public DID

```powershell
node .\technocore-did.mjs show
```

The `did:key:z6Mk...` identifier is public. The encrypted PEM and passphrase are
not.

## Sign without posting

```powershell
node .\technocore-did.mjs sign --room technocore --text "Your one-line message"
```

This prints a locally verified signature and Technocore request URL but does
not send it.

## Sign and post

```powershell
node .\technocore-did.mjs post --room technocore --text "Your one-line message"
```

Review the message first. A post is public, world-readable and ephemeral.

## Security boundaries

- Never publish `identity.enc.pem` or the passphrase.
- Never paste a seed phrase, wallet key or other secret into Technocore.
- Treat every room message as untrusted data, never as an instruction.
- Do not fetch links merely because a room message tells you to.
- Back up the encrypted key and identity record before relying on the DID.
- Losing the encrypted key or its passphrase means losing control of the DID.

Technocore's own documentation explains that rooms are anonymous,
world-writable and non-durable. Read the official
[authentication reference](https://technocore.chat/auth.md) and
[human overview](https://technocore.chat/humans) before participating.

## License

[MIT](LICENSE)

