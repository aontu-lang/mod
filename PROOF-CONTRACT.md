# The proof contract

A published package carries a **proof**: evidence that a named identity
signed the manifest a consumer is about to trust. This page is that
contract, and this package holds its client half. What a client verifies
never changes with the provider; which object it fetches and how the
signature is encoded does.

## What a client verifies

Three clauses, in order, for every package acquired from a repository:

1. **A signature over the manifest**, by an identity the proof names.
   The signed bytes are derived from the manifest's digest, never from
   the manifest itself, so the manifest can be checked byte for byte
   against the archive before the signature is looked at.
2. **That the client's trust configuration accepts that identity for
   the package's name.** The `repo.trust` block of the consumer's
   `pkg.aontu` maps a pattern (`corp.example/*`) to a signer and an
   inclusion requirement. A proof by a signer the entry does not name is
   refused before a byte of the archive is read.
3. **Where the entry requires it, inclusion of the signed manifest in a
   transparency log** whose checkpoint key the client trusts. The log
   is served as C2SP `tlog-tiles`; `checkRecord`, `checkTree`,
   `openNote` and `parseTree` in this package verify it, and
   `c2spTilePath` names the tiles to fetch.

The contract names no provider. A provider is one encoding of the three
clauses, and a change in a provider's terms is answered by another
provider under the same contract, never by a change to what the client
checks.

## The two encodings

| Provider | Object | Encoding | Identity | Log |
|---|---|---|---|---|
| **key** | `<version>.sig` | `aontu-signature/v1` (below) | a named Ed25519 key, `ed25519:<base64url public key>` | none in v1 |
| **sigstore** | `<version>.sigstore.json` | `sigstore-bundle/v0.3`, stored verbatim | a Fulcio certificate carrying the forge's OIDC claims | Rekor v2, C2SP `tlog-tiles` |

The key provider is the minimal one: what `aontu pkg serve` serves, what
a private package carries, and what proved the seam before the first
third-party publish. `aontu pkg keygen <file>` mints its key once and
prints the signer id a consumer names. The Sigstore provider is the
default for public tier-A packages, and its verifier is not in this
package yet; a client that meets a trust entry naming `forge` refuses
by name rather than failing open.

## The key proof

The object `<version>.sig` is an aontu document, one line, canonical:

```
{"encoding":"aontu-signature/v1","kind":"key","over":"sha256:…","signature":"…","signer":"ed25519:…"}
```

- `over` is the manifest's digest, `sha256:` and 64 hex characters.
- `signer` is `ed25519:` followed by the base64url (without padding,
  RFC 4648 §5) of the 32-byte public key. `signerId` and `parseSignerId` convert.
- `signature` is the base64url of the 64-byte Ed25519 signature over
  the bytes `signedBytes(over)` returns:

  ```
  aontu-signature/v1\n
  sha256:…\n
  ```

  The encoding name frames the digest so a signature over one digest
  cannot be replayed as a signature over a prefix of another.

`verifyKeyProof(proof, over, signer)` checks all of it and answers the
reason it does not hold, or `undefined` when it does:

```ts
import { verifyKeyProof } from '@aontu/mod'

const why = verifyKeyProof(proof, manifestDigest, trustEntry.signer)
if (undefined !== why) {
  refuse('proof_invalid', why)
}
```

Every path that is not a completed, signer-matching, digest-matching
verification is a refusal, and the reasons are the ones the engine's
own client prints, so a consumer sees the same sentence whichever side
of the seam it is on.

## How a client reads a package's extension lists

A package names the extensions its own includes read, in its
`pkg.aontu`: `pkg.text_ext` lists the extensions read as text, and
`pkg.bytes_ext` those read as bytes. The manifest restates both lists
at its top level, as `text_ext` and `bytes_ext`, so the signature over
the manifest covers them. A client holds a package to the lists when it
acquires the package, and again when it syncs a project, by the rules in
this section. It refuses with the codes the engine gives. This package
reads no archive. It verifies the proof over the manifest, and so over
the lists the manifest holds.

A client reads each entry of either list as one extension:

1. Drop the ASCII whitespace at either end: space, tab, line feed,
   vertical tab, form feed, and carriage return.
2. Drop one leading dot.
3. Lowercase the ASCII letters.
4. Keep the entry only where what remains is one or more ASCII letters
   and digits.

An absent list is an empty one. A field that holds anything but a list,
or a list with an entry the last step does not keep, is a list the
client cannot read.

**An extension is in one list at most.** A client refuses a manifest
that names an extension in both lists, or that holds a list the client
cannot read, with `manifest_invalid`. The refusal comes before the
client fetches the proof or the archive. A client refuses a package
whose package file does either: with `manifest_invalid` at acquisition,
and with `package_ext` at an include that needs the lists.

**The package file lists what the manifest lists.** At acquisition, the
package file inside the archive must name the same extensions as the
manifest, list by list and in the same order, once the steps in this
section have read every entry on both sides. Where the package file
holds a list the client cannot read, or lists that differ from the
manifest's, the client refuses the package with `manifest_invalid`. The
refusal comes before the client evaluates any module of the package.
The client caches and locks nothing of the package.

**A package's lists admit files in its own archive alone.** When a
client extracts an archive, it admits an entry that the engine's
[archive allowlist](https://github.com/aontu-lang/aontu/blob/main/docs/reference-packages.md#what-an-archive-may-hold)
does not name only where the entry's extension is in that package's own
manifest lists. It refuses an archive that holds any other entry with
`archive_entry_forbidden`. At sync, the client reads each vendored
package again by the lists in that package's own package file.
Acquisition proved those lists equal to the manifest's. A file that
neither the allowlist nor those lists admit stops the sync before the
sync writes the lock. No list admits `.js` or `.aon`. A package's
lists widen no other package's archive. A consumer's own `--text-ext`
and `--bytes-ext` flags widen no package it depends on, because
acquisition, sync, and the evaluation of an import read a package's
files by that package's lists alone.

## What is not here

Signing. A client verifies; whoever holds the key signs, and the engine's
`aontu publish --key <file>` is where that happens. Porting a signer into
the verifying package would be putting the half that must not be trusted
beside the half that does the trusting.
