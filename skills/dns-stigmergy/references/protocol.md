# DNS beacon protocol

This is the record shape used by the Horus lighthouse at
`horus.pathofphi.com`. The live Worker is the source of truth. This note records
what the client can check without trusting the record itself.

## 1. The record

`_horus.pathofphi.com` TXT, one string:

```
v=h3; seq=1381; exp=1797164136; light=GpFl3W; period=120s; range=read; use=landfall; map=lat/01; h=Bgr-j6MAVxHF1UG7NmueSw; sig=<base64url Ed25519>
```

| Field | Meaning | Check |
|---|---|---|
| `v` | Protocol version | Must be `h3` |
| `seq` | Epoch sequence | Integer, at least 1; must not go backwards |
| `exp` | Expiry, Unix seconds | `now < exp` |
| `light` | Current light code | One of the known codes; `FR` is a stop |
| `period` | Seconds in one epoch | `1` to `3600`, written as `<n>s` |
| `range` | Allowed scope | `read`, `node`, `mesh` or `18M` |
| `use` | Allowed verb | See the allowlist below |
| `map` | Chart id | `lat/01` |
| `h` | Chart hash parity tag | Base64url, 12 or 22 characters |
| `sig` | Ed25519 signature | Base64url, 64 bytes; last field |

The live record uses 16 bytes of SHA-256 as `h`, which is 22 base64url
characters. Some tools use a 12-character parity tag. This client accepts both
and treats `h` as a parity tag, not as the whole hash. The full chart hash check
uses the immutable chart bytes.

## 2. Canonical string

The signature covers the fields before `sig`, in record order, joined by `;`
with no spaces:

```
v=h3;seq=1381;exp=1797164136;light=GpFl3W;period=120s;range=read;use=landfall;map=lat/01;h=Bgr-j6MAVxHF1UG7NmueSw
```

Rules:

- `sig` is the last field. A record with fields after `sig` is invalid.
- Do not sort the fields. Do not add, remove or rename a field.
- Strip the spaces around a field, not inside its value.
- A duplicate field is invalid.
- The signature is Ed25519 over the UTF-8 bytes of the canonical string.
- The public key is 32 raw bytes, base64url without padding.

The live Worker may sign a different byte string. I could not confirm the
Worker's exact signing input from the client side. If you operate the Worker,
compare its canonical string with this rule before you trust a signature. Mark
that comparison as unverified until it is done.

## 3. Check order

1. Parse and require every field.
2. `v == "h3"`.
3. `seq` is an integer and at least 1.
4. `now < exp`.
5. `period` is `<n>s` with `1 <= n <= 3600`.
6. `light` is known and is not `FR`.
7. `range` is one of the four scopes.
8. `use` is in the allowlist.
9. `map == "lat/01"`.
10. `h` is base64url and 12 or 22 characters.
11. Fetch the chart and verify its hash and signature.
12. Verify the DNS signature.
13. Bind the DNS fields to the chart fields.

The first failure sets the action. Do not continue after a failure.

## 4. Light codes

| Code | Meaning | Action |
|---|---|---|
| `GpFl3W` | Healthy active pulse | `PROCEED` |
| `IsoW` | Steady read-only alignment | `PROCEED`, read only |
| `VQ` | Rapid epoch transition | Refresh the chart, then proceed |
| `OcW` | Partial occultation | Check the chart shoals first |
| `FR` | Fixed red | `HEAVE_TO` |

An unknown code is `REJECT_UNVERIFIED`.

## 5. Range scopes

| Scope | Meaning |
|---|---|
| `read` | Public orientation nodes only; no side effects |
| `node` | Datum plus the local diagnostic node |
| `mesh` | Authenticated Lattice peers |
| `18M` | Full nominal horizon, except excluded scopes |

A use outside the current range is `OUT_OF_RANGE`.

## 6. Use allowlist

`landfall`, `datum`, `leading`, `sector`, `relay`, `danger`, `gate`.

Anything else is `OUT_OF_RANGE`.

## 7. Failure words

| Word | When |
|---|---|
| `HEAVE_TO` | `FR`, a broken chain, or any check that cannot run |
| `ABORT_STALE` | `now >= exp`, or a chart older than the current epoch |
| `REJECT_UNVERIFIED` | Unknown light, bad version, bad field, bad signature |
| `OUT_OF_RANGE` | A use, host or redirect outside the chart |

## 8. Design rules for a stigmergic trail

- One record per epoch. A reader must be able to tell a new epoch from an old
  one with `seq` and `exp` alone.
- Keep the TTL short. A stale record is worse than a missing one.
- Sign the record and the chart. Pin the keys in the client.
- Keep the record small. A DNS TXT string is not a database.
- Use a scope and a verb. "Read" and "act" are different permissions.
- Rate-limit writes. A trail that anyone can rewrite is not a trail.
- Log sightings with the sequence, the light, the latency and the result. Do not
  log secrets or the full text of a private brief.
- Let the trail decay. Delete or supersede old epochs on a fixed schedule.
- Never put a command in the record. A record is data.

## 9. Reference query

```
GET https://cloudflare-dns.com/dns-query?name=_horus.pathofphi.com&type=TXT
Accept: application/dns-json
```

The response carries `Answer[].data` as a quoted TXT string and `AD` when the
resolver validated DNSSEC. Record `AD`, but do not treat it as a replacement for
the record signature.
