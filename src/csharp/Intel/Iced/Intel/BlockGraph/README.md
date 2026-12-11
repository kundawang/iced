# Block graph scanner

A bounded, resumable basic-block control-flow-graph builder. It takes one or more
**non-contiguous code regions** and a set of entry IPs and reports every basic block
reachable from those entries, together with direct branch/call edges and decoder errors.

## Why it exists

A naive scanner keeps a `Dictionary<ulong, Block>` plus a queue of pending starts. On dense
16 MiB inputs that allocates millions of heap objects, and "cancel and resume" has nowhere
deterministic to restart from. This scanner instead stores its **entire scheduling state** in
a packed 2-bit-per-byte map (one 32-bit word per 16 bytes):

| State | Meaning |
| --- | --- |
| `Undiscovered` | No control-flow edge reaches this offset yet |
| `Pending` | A block start that still has to be decoded |
| `Done` | Block finished and reported exactly once |
| `Error` | Decoder error (permanent invalid, or transient truncation) |

A 16 MiB region therefore costs **exactly 4 MiB** of block state, with no per-block objects
and no input-sized queue. Pending starts are found with a word-at-a-time bit scan, so the
scheduler never holds a separate work list.

## Usage

```csharp
var regions = new[] {
    new CodeRegion(sectionAData, baseIPA),
    new CodeRegion(sectionBData, baseIPB), // may be at a completely unrelated IP
};
var scanner = new BlockGraphScanner(
    regions,
    entryIPs: new ulong[] { baseIPA },
    bitness: 64,
    blockCallback: block => { /* record block */ },
    callCallback:  call  => { /* record direct call edge */ });

BlockGraphScanResult result = scanner.Scan(cancellationToken);
```

Each `BlockInfo` gives the block's start/end IP, how it terminates
(`Return`, `ConditionalBranch`, `UnconditionalBranch`, `IndirectBranch`, `Interrupt`,
`Exception`, `RegionEnd`, `Error`), its direct target and fall-through IPs (each flagged when
it points outside every known region), and the `DecoderError` when applicable. Direct calls
do not terminate a block; they are reported separately through `CallInfo` while scanning
continues at the fall-through IP.

## Resumability

Every map transition is committed **before** a block is reported. The live
`scanner.Checkpoint` is therefore always a consistent restart position.

- **Cancellation** — `Scan(token)` returns with `Cancelled` at a block boundary. Calling
  `Scan` again (same instance, or a new one via `FromCheckpoint`) continues from the
  checkpoint. A block that was in flight stays `Pending`, so it is redone once and only once;
  finished blocks stay `Done` and are never reported again.
- **Persistence** — `checkpoint.Save(stream)` / `BlockGraphCheckpoint.Load(stream, lengths)`
  serialize the full state across processes. Region count and byte lengths must match on load.
- **Truncation** — when an instruction runs off the end of a region the block is **not**
  emitted; its start is recorded in the checkpoint and `Scan` returns `Truncated`. After the
  region data is extended, call `RetryTruncated()` and scan again. Permanent
  `InvalidInstruction` errors are emitted as normal `Error` blocks and are not retried.
- **Cross-region back edges** — enqueuing a start in an already-swept region reopens it; the
  scheduler runs additional rounds until no region has pending work.

## Guarantees

- Block start/end IPs, direct targets, return branches and error positions match a linear,
  queue+dictionary reference decoder (see the unit tests' `ReferenceScanner`).
- Existing whole-buffer `Decoder`, formatter and instruction-info entry points are untouched;
  this component is purely additive and compiled under the same `DECODER`/`INSTR_INFO` flags.
