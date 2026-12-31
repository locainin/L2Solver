# Forensic recovery that can finish and be verified

**L2Solver · Offline extraction · Design, implementation and release gates**

Give every admitted unit of analysis a durable place in the recovery job. A full memory page should cause another page to be read. A full disk should leave a verifiable point from which work can resume. An examiner should be able to distinguish a negative finding from work the tool never finished.

**Decision** — Use a transactional, disk-backed store per active Case for evidence, pending work and committed progress. Keep the input read-only. Stream the final evidence package from a consistent snapshot. Implement this first on a synthetic capture where the only recoverable object falls after the current scheduling cutoff.

## Code boundaries

The `workbench` Cargo feature enables the offline toolset. The `workbench` subcommand is one client of that toolset.

- `l2-workbench` owns evidence, parsers, reconstruction and derivation semantics. It does not parse CLI arguments.
- `l2-cli/src/investigation` owns collection assembly, recursive traversal, saved jobs and evidence queries. The earlier `workbench recover-collections` and `workbench search-collections` entry points call this same implementation.
- `l2-cli/src/export` owns general extraction and publication. The package verifier in `result_directory` checks published data independently.
- `l2-cli/src/input.rs` handles bounded regular files and streaming digests. The read-only ustar walker in `tar.rs` validates the entire archive before either recovery path sees a member.

The UI and engine still ship together. Indexed capture acquisition in `workbench/full_source` serves both investigation and export. General extraction also calls the workbench recovery executor. Keep command routing out of these shared services so moving the command later does not require copying the engine.

## Implementation status

There are two storage modes. Ordinary extraction retains the established cache and disposable modes. On Linux, `--workspace` puts the plan, checkpoints and sealed recovery graphs in a private job. It uses the same analysis algorithms and package verifier. The full architecture below includes migration goals that still require a bounded reader in every consumer.

| Phase | Implemented and exercised | Remaining boundary |
| --- | --- | --- |
| 1. Account for missing evidence | Page receipts identify source, interval and disposition. Blocked frame intervals carry their exact cursors. File checks, bounded record learning, rule application and report completeness have separate counters. | Some searches still summarize omissions without a resumable per-rule interval. |
| 2. Store the active graph | Workspaces commit SQLite graphs with recovery checkpoints and completed stages. The package writer streams a pinned read transaction in bounded pages. Memory and disk backends share a canonical encoder. | Live relationships spill to indexed SQLite storage. Packed reports stream through checkpoint write and restore. Ordinary blobs enter the SQLite graph in checked windows. Fresh reconstruction, mutable derivations and checkpoint restoration still retain nodes, source ranges and ordinary payloads in a Case. Sealed workspace replay and artifact selection use bounded graph reads. Their quotas apply even when the database can store a larger graph. |
| 3. Finish the tail | Bounded round-robin pages visit dense fixed-width runs, uniform delimiter runs and constant-stride length-prefixed runs. The original short tail, mapped packet offsets, promoted findings and uncertain transforms retain separate evidence. | Variable-width rules and explicit recipes keep their individual input path. Reading a frame for file checks establishes no negative about other interpretations. |
| 4. Apply downstream rules | Fixed-width families can use a source run and a frozen selector beyond the 4,096-input materialization limit. Each selected frame contributes once in session order. Parse receipts preserve the original ordinals of rejected records. An in-flight rule persists its input cursor, parse state and charge across pages. Stage 50 records the post-application boundary, remaining budgets and next cohort when a checkpoint is due. [Collection recovery](capture-regressions.md) uses a separate resumable cross-flow plan. | Learning samples frames. Per-session input and parse limits still apply. Some downstream operations keep their working set in memory and restart at a task boundary. |
| 5. Resume safely | An atomic rename installs the initial source-bound plan under a private lock. Resume checks the source digest, resolved plan and publication digests. Checkpoint version 15 and recovery stage 53 separate incompatible state. Active graph, executor and work counters use a common committed generation. | Resume starts from the last durable boundary. A hard stop may leave private staging files and uncommitted computation. A fresh disposable run has no durable restart point. |
| 6. Publish and verify | The v8 verifier reconciles ordered task dispositions with each Case ledger and its manifest and checks frame intervals, receipt links, run descriptors, referenced nodes, promoted frames and gap bitmaps. Large indexes spill to private SQLite storage. | Earlier packages may lack interval or ledger details. Descriptor-only bytes cannot be independently rehashed from the sidecar. Direct packet lookups do not compute transitive ancestry. |
| 7. Qualify and promote | Generated captures, differential graph and package tests, interruption tests, corruption checks, resource sweeps and scale tests cover separate parts of the pipeline. Private jobs are opt-in for extract and enabled by default for investigate. | End-to-end extraction still requires whole-Case admission. The graph and frame stress tests exercise specific operations. They do not establish a memory ceiling for a complete investigation. |

### What the receipts establish

A delimiter stream can use the compact queue only when a complete scan confirms identical intervals up to 4,096 bytes and a trailing remainder shorter than the interval. The delimiter belongs to the frame. Each page retains the delimiter byte, which the verifier reconciles with the original framing rule. An interval change anywhere in the stream selects the ordinary path.

A length-prefixed run uses the same queue when every complete frame has the same stride. The receipt retains the original field offset, size and byte order. Validation checks the prefix bytes and the final boundary. An incomplete suffix stays separate. A varying stride uses the individual frame path.

A decoded run can inherit the transport context only through a completed decoder and its exact input links. Decoded frame offsets refer to the decoded bytes. They never claim a direct range in compressed packet bytes. Short transform traces keep the recipe, work and outcome for each occurrence. A positive or unresolved preview returns to ordinary processing.

For grouped single-byte negatives, the discovery report binds the ordered decoder node IDs, uncompressed lengths and digests. Every input must be at most 4,096 bytes. A two-byte pass also requires whole pairs, a surviving two-byte hypothesis and a single episode in the frozen input plan. Two disjoint fields plus payload cannot fit in two bytes. The single episode rules out an independent second session. Explicit recipes or schemas bypass this shortcut. A proposed transform, an uncertain screen or an insufficient work allowance prevents a negative for that rule. The verifier rebuilds the digest from evidence links and checks the total against `grouped_frame_negatives` in each ledger since stage 48.

Stage 49 adds a native framing policy to the fast profile. A single decoded input with no explicit recipe, framing rule or record schema can use POSIX ustar boundaries. The parser checks every header, supported entry type, name, size, checksum, padding byte and terminator before assigning this policy. A malformed or unsupported archive, an empty file list or a shared cohort keeps the generic search. A native receipt names the original decoded blob and records the exclusion of speculative wire framing. Each regular entry has a member node with its name, ordinal, decoded offset, length, digest and derivation link. Nonempty members enter the recovery queue. Empty members retain their positions. The verifier checks archive ownership, the ordered member layout, reserved space for the terminator and exact structural links. Normal and deep recovery continue to search the entire decoded input for protocol hypotheses.

Stage 51 records `fast_native_http` when every observed byte of every input run in a framing cohort belongs to complete native HTTP messages. It records `fast_native_smtp` for complete, strictly parsed command or reply sequences. In both cases the report explicitly excludes speculative binary framing over the envelope. File recovery, raw stream evidence and independent native body handling remain active. Explicit recipes, schemas and framing rules bypass this automatic choice.

Stage 53 preserves the FTP entry limit and omitted byte range as an alternative interpretation when the limit falls in a single fully framed HTTP body with an explicit Content-Length. Both stream boundaries must be known. Truncated bodies and trailing data still leave the analysis incomplete.

Stage 52 records `fast_http_chunk_limit` for one known-start HTTP response with matching application checks, message candidate and unparsed suffix. The receipt identifies both nodes, the chunk count and the unparsed interval. This is a policy exclusion of speculative framing, with incomplete HTTP coverage. Mixed cohorts, other parser limits and explicit framing requests keep general discovery.

A frame's identity is its framing receipt plus its zero-based ordinal. The per-page source digest covers the actual input bytes. A short tail is outside the complete-frame index. In a completed interval, the sum of file negatives, promoted frames and inconclusive frames equals the number of visited ordinals. The hexadecimal `bitmap_hex` in a `framing_search_gaps` record decodes to bytes in least-significant-bit-first order. The package includes the map even when ordinary binary blobs are represented by digest alone. Set bits are relative to the first frame of that interval. A blocked interval has a separate omission.

A multi-page automatic cohort budgets the individual frame, proposal report and each transform's receipt and output together. Short one-byte partitions count toward the same cohort allowance. For irregular delimiter and length-prefixed frames, the original nodes keep their source mappings. A completed content screen can record a negative directly on those nodes. Hits, uncertain checks and explicit recipes keep their ordinary recovery tasks.

The preview uses the same transform proposals and validators as recovery. Each frame allows up to 32 recipe attempts and at most four transform levels within the selected policy. A preview output can occupy one 4 KiB page. A larger expansion returns to the coordinator for normal resource admission. The queue charges the source scan before performing extra work. Identical negatives within a page can share a byte check. Record interpretation remains specific to each occurrence.

Automatic schemas may share a dense, unresolved candidate when each contributing native frame supplies a single record. Sharing requires the same ordered frames, group ordinal and output bytes. Groups with more than 128 contributing frames use their own nodes so that the member list stays within the node detail limit. The first receipt is directly named. Each subsequent receipt keeps its own parser interpretation and links to the representative. The lookup index is derived from committed nodes on restore. A failure cannot add uncommitted aliases to the index.

### Storage limits and recovery

A conventional workbench Case bounds relationship descriptions at 131,072 and logical links at 1,048,576. Up to 16 adjacent links can share a description when the relation, status and reason match and exactly one endpoint changes between links. Every link has its own directed endpoints, position and memory charge. The reported slot count is the larger of the number of descriptions and the number of eight-link blocks, rounded up. Older encodings retain their own limits. On 64-bit systems, native file extraction selects paged storage before admitting the first packet. Native cache version 13 separates these Cases from standalone version 12 readers. Extraction can append up to 10,000,000 logical links to a single mutable Case in all storage modes. This limit counts distinct descriptions and repeated observations one link at a time. The same paged policy admits up to 1,048,576 active nodes, one blob per possible source and node, and 10,000,000 source ranges. Each node still admits at most 4,096 encoded detail bytes. When any of these dimensions outgrows the legacy stream format, worker handoff, the next checkpoint and the completed stage use SQLite. This does not reserve a million nodes or waive memory admission. On restore, the caller's frozen plan controls admission even when an earlier checkpoint fit in the stream format. Legacy workbench JSON and snapshot encoders reject oversized graphs before writing an unreadable file.

Version 8 removes the in-memory Case ceilings on total nodes, links and detail bytes from the streaming package format. The workspace writer reads up to 1,024 nodes or links per page. It streams blob data in 64 KiB windows. Individual records, compressed runs, reference tables and the overall package still have limits. The verifier keeps up to 8,192 blob entries and 4,096 keys in the smaller reference indexes before moving them to a private temporary database. Blob lengths, positions and orphan checks still apply after spilling. It checks row digests and counts before accepting the result.

The live Case can compress generated framing and record discovery receipts up to the 16 MiB protocol report limit. The smaller receipt classes retain their 4 MiB limit. A paged Case moves a compressed package of at least 64 KiB into an anonymous file. Its descriptor authenticates the packed bytes and the original JSON. Rollback removes references to uncommitted packages. A sealed graph stores the exact packages in authenticated SQLite chunks. Read and restore can each admit one bounded package at a time. Publication reproduces the original JSON and digest. Ordinary evidence bytes never opt into receipt decoding based on a magic prefix alone.

Live recovery keeps the first 16,384 links in memory. The next append transactionally transfers them to private SQLite storage. Membership checks use separate indexes for endpoints and exact reasons. A failed append keeps the visible prefix unchanged. Rollback moves the visible boundary back, and later writes replace discarded rows. Each ordered read checks its ordinal and digest. Durable restart relies on a separate committed graph, so losing the scratch journal does not lose a completed checkpoint.

When a checkpoint contains more than 16,384 links, restart verifies all rows in its sealed SQLite copy and retains that read transaction. The active journal starts empty. New links can extend a group across the boundary. Reads, witness queries and rollback preserve the original order. The private copy lives outside the cache generation until the last Case using it is released.

While the links are resident, the relationship index stores a single entry for the newest link in a lookup bucket. When a new link displaces it, the prior link enters the index for exact reasons. Rollback restores both lookup paths. A hash match always requires comparison against the original fields.

Recursive expansion reads validated input IDs in sorted pages of 1,024. After 4,096 distinct receipt and input pairs it transfers the index to a private SQLite database. Duplicate links do not duplicate work. The reader checks the row digest and expected count, and checkpoint restoration rebuilds the index from committed relationships.

The scheduler orders source roots by priority, content digest and node ID. It holds up to 1,024 keys in memory and reads larger tables in 128-key pages. Checkpoint version 15 records the number of roots, cursor and preceding node ID. Restore reconstructs the order from committed evidence and validates the cursor before it can skip any source.

The executor indexes decoding outputs, contextual views and candidate records by the earliest committed node for each key. Each lookup table holds up to 4,096 entries in memory. A larger table transfers its rows to an anonymous SQLite database in one transaction and releases the hash table's memory reservation. A lookup checks the selected row's key and node against its digest. A miss checks the affected bucket's count before permitting a new representative. Resume rebuilds these indexes from the committed Case prefix.

Generated record and transform reports can use bounded, lossless compression in the active graph. Logical scan charges still include the uncompressed report lengths. Publication restores the original JSON and checks its length and SHA-256. Direct workbench inputs retain their original bytes.

For 64-bit extraction the pending queue holds one ID per admitted candidate. The scheduler reserves capacity on demand. The number of accepted candidates, identity charges and parent links still have their own ceilings. Tying pending IDs to node count could lose work when a single input proposed several independent checks.

The pool size uses the execution budget, including any resume override. Before creating threads, the scheduler allows one full protocol report per potential worker in the quarter of the budget used for Case buffering. This limits startup overhead on many-core systems without changing the frozen search plan. Worker admission forecasts dense framing growth from reconstructed TCP runs. A large run or a cross-session search can wait for earlier workers to drain. Actual allocations still require admission. The memory budget covers tracked logical allocations. Process resident memory can exceed it through allocator retention, worker stacks and other untracked allocations.

The frame queue records a digest of each serialized row and keeps a separate count of committed intervals. Before a checkpoint or an interruption report, it checks both the rows and their count. It also checks that the store is empty when the last interval leaves. Active scratch storage is private and disposable. Recovery uses the last compatible checkpoint if the process stops.

### Operating procedure

```sh
l2solver extract --workspace work.job --no-cache --memory-limit 2GiB --jobs 3 input.pcap -o package
l2solver extract --resume work.job --jobs 1 --execution-memory-limit 4GiB
l2solver verify-extract package --source input.pcap --json
```

Start with existing parent directories and distinct names. Use the second command after interruption. The positional argument becomes the workspace when `--resume` is present. The restore path permits changes to concurrency, presentation and tracked working memory. The optional `--execution-memory-limit` selects a budget for the current attempt. The original `--memory-limit` continues to determine the analysis plan, checkpoint structure limits and cache keys. It rejects analysis overrides, changes to the acquisition or resolved plan, and a different digest for an existing publication. A verified complete package is reusable. A partial package that reports a memory denial is retried on resume. Supplying an explicit execution budget also retries a verified partial package. Both paths keep the frozen plan and committed stages. For other partial packages, a plain resume reuses the package and preserves its partial status. A fresh disposable extraction remains available with `--no-cache` alone.

`plan.json` records the source, destination, resolved settings and a checksum of the serialized plan. `status.json` gives the generation, state, reuse counter and publication details. A crash can leave a previous running marker. The exclusive lock determines whether a writer still owns the job. The controller installs each file by syncing a temporary file, renaming it and syncing the directory. The plan checksum and local manifest digest detect changes but cannot authenticate a writer with access to both. Keep the manifest digest independently and supply it with `--manifest-sha256` when verifying.

Before the output directory is replaced, `staged_publication` records the sealed candidate while `publication` retains the last committed package. A failure or retry preserves those digests. Resume verifies any existing output against them. A successful publication clears the candidate. Use a new workspace when an older plan has incompatible recovery versions. Preserve previous results independently.

Each workspace has dedicated stage and state roots. Recovery checkpoints stream a closed SQLite database into the graph component, leave the separate blob stream empty and commit the executor stream and metadata under the same generation. A cursor-only commit can reuse the immutable graph. The generation loader checks component hashes before the database reader checks logical identities and references. Strict mode rejects corrupt stored data. The checkpoint codec needs space for a scratch database during writes and restores. Completed recovery stages store `case.sqlite` directly. A private job reserves quota credit in 8 MiB blocks and drops unused credit on commit. This limits metadata syncs during large copies without changing shared cache quotas or the checkpoint byte ceiling.

A workspace can retain source and recovered bytes. Keep it owner-only. Budget disk space for the last good generation, in-flight copies and the output directory. After a hard stop, a private `.l2solver-stage-*` sibling may remain. It has no publication authority. Confirm ownership and preserve any required evidence before removing stale files. Shared cache pruning does not expire jobs.

### Reading the results

- `record_learning_frames_not_sampled` counts frames excluded from learning. A learned rule can still be applied to them. `omitted_record_input_frames` counts unavailable application inputs. The same physical bytes can occur in several framing hypotheses.
- `scope.blocked_frames` describes interrupted frame intervals. The verifier checks those intervals against the page sequence and the unexamined count. Legacy packages lacking necessary fields can receive a bounds check with `exact_frame_coverage` false. A true value establishes that the intervals were accounted for. An inconclusive interval remains inconclusive.
- `scope.recovery_ledger` counts each accepted scheduler identity once, including restored tasks. The verifier reconciles all 11 task types and their states with `discovery_coverage.recovery.stages`, checks the candidate count and balances each work budget. Queued, running, context-pending, omitted or resource-exhausted tasks rule out a complete export. These totals describe scheduler entries. They do not supply a separate restart cursor for each input to every rule.
- Stage 47 adds `scope.task_dispositions` to each retained Case, including replayed Cases. Each scheduler identity has two ASCII characters at twice its zero-based candidate index. The first character names the operation. In order, A through K mean transform, transform discovery, framing discovery, frame materialization, record discovery, relational discovery, incremental relational discovery, record assembly, embedded discovery, structural validation and recursive expansion.
- The second character gives the state. Digits 0 through 9 mean queued, running, context pending, validated, derived, hypothesis, rejected, unsupported, omitted and resource exhausted. For example, `H4` records a derived record assembly. The verifier recounts every stage and state and rejects unknown codes, truncated pairs, missing entries and differences from the Case ledger. `task_dispositions_verified` requires these entries for every selected Case. An older package can still pass its aggregate checks.
- `recovery_ledger_verified` is false for earlier formats and omitted Cases. When Cases are missing, the retained counts provide lower bounds. A verified ledger can still record resource stops and omissions.
- `source_verified` checks the supplied capture. `output_hashes_complete` covers the package receipts. Both can be true with `export_status` equal to `partial`. Keep the exit status and the limitations with any exported artifacts.

Every regular input file gets a full SHA-256 identity and `evidence_retention=all_cases`. File extraction streams Case records without a fixed aggregate compressed byte quota. The verifier still checks lengths and per-record bounds. Standard input retains its 512 MiB sidecar limit. Only explicit workspaces retain a private durable restart point after a failed publication.

### Repeatable qualification

On Linux with a systemd user session, run `scripts/test-extraction.sh --qualification`. The script runs the optimized workbench and extraction targets, followed by the scale and restart tests. It requires no external captures. Run the [optional example replays](capture-regressions.md) separately.

```sh
scripts/test-extraction.sh
scripts/test-extraction.sh --scale
scripts/test-extraction.sh --frame-scale
scripts/test-extraction.sh --active-graph-scale
scripts/test-extraction.sh --memory-scale
scripts/test-extraction.sh --workspace-crash
scripts/test-extraction.sh --relational-scale
cargo nextest run --locked -p l2-workbench --test workbench --test-threads 3
L2_GRAPH_NODES=1000000 L2_GRAPH_LINKS=10000000 scripts/test-extraction.sh --graph-scale
```

The normal-profile sweep checks 1, 10 and 100 generated flows at 256 MiB with two workers. The 100-flow run retained 100 distinct PNGs, 101 Cases and zero omissions. A separate 128 MiB refresh on this host was refused. All 104 existing file digests stayed unchanged and the original pinned manifest verified. Low-memory behavior depends on host pressure. The deterministic regression uses a deliberately insufficient reader budget.

The relational batch qualification checks a larger four-session fixture. At 512 MiB it compares four distinct Cases across serial and parallel scheduling, a cold strict cache and a warm optional cache. All four warm entries must be reused. It also probes 64 and 128 MiB. Each low-budget probe distinguishes completion, a refusal with a checked budget calculation and a partial publication after a live memory denial. The partial case must retain the exact known PNG and its provenance, account for every candidate and preserve its limitations. A retry with more working memory reopens the denied search while preserving the acquired evidence.

The Linux interruption test uses a separate 512 MiB job. It kills the two-worker CLI after several graphs reach disk, resumes with one worker and verifies the result against the capture. It compares all 100 images, artifact metadata, discovery coverage and compressed evidence with an uninterrupted extraction.

The active graph qualification appends ten million individual links under an 8 MiB logical budget, rejects the next link and reads every pair back in order. The indexed live graph took 58.86 seconds with peak RSS of 10,904 KiB in a release run. The separate optimized graph workload uses shared ordered lists of 1,024 inputs. It reopens the database, checks logical links and reverse lookups, streams the package and decodes it independently. The figures below measure the test process on this host with compilation excluded. The smallest run also restores the in-memory Case for comparison.

| Nodes | Logical links | Database bytes | Peak RSS (KiB) | Elapsed (s) |
| ---: | ---: | ---: | ---: | ---: |
| 10,000 | 100,000 | 962,560 | 21,208 | 2.15 |
| 100,000 | 1,000,000 | 8,720,384 | 15,032 | 8.10 |
| 1,000,000 | 10,000,000 | 89,645,056 | 13,792 | 67.44 |

The frame test screens 100 million synthetic fixed-width occurrences with transforms disabled. Repeated negative content can share checks within a page. The only PNG is at ordinal 99,999,999. The memory sweep freezes the 512 MiB analysis plan for a split archive. It compares the exact compressed evidence and recovered bytes across execution budgets of 64, 128 and 512 MiB, 1, 2 and 8 GiB and automatic detection. All seven settings matched, with a peak of 5,327,520 tracked bytes per run. These tests do not measure full extraction of a 100-million-frame capture.

For the additional full-size general extraction matrix, see [whole-capture ordinary extraction](capture-regressions.md#whole-capture-ordinary-extraction). It uses the same four original captures as the collection plan and checks the native HTTP evidence independently.

### Engineering log

- Reproduced a shared-cache restart reverting to 131,072 slots after a small checkpoint. A regression now crosses that boundary, restarts from the larger database, appends another observation and checks a separate cold and warm cache replay.
- Measured 16,385 duplicate private journal rows after restoring 16,385 relationships. The same test now requires an empty journal after restoration and exactly 19 rows after 19 appends.
- Reproduced a coordinator refusing its own checkpoint above 131,072 relationship slots. The coordinator now checks the full ordered prefix above the legacy JSON boundary. It rejects changes to the last link and preserves the old digest within that boundary.
- Reproduced an impossible resource balance in the aggregate of two Cases. Verification now checks every reported ceiling, charge and remainder. Where a package lacks complete Cases, each newly declared minimum or maximum must be attainable by the missing population. The tests enumerate small budgets and exercise sums beyond 64 bits.

- Reproduced a timing-dependent failure when a periodic SQLite save ran under a 128 MiB compressed-cache fixture limit. The final graph occupied 188,514,304 bytes. The dedicated workspace fixture now uses the normal 2 GiB checkpoint ceiling and always exercises a late save. The exact-size test still rejects a checkpoint one byte over budget.
- Compared generated disk graphs with the in-memory reference, including ordered origins, filtered reads, inline receipts and byte-identical publication. Compared a private workspace with cold, warm and disposable extraction of a split archive.
- Exercised interrupted publication on both sides of replacement and rejected a third manifest digest. A failed retry retains the previous publication.
- Checked a 65,545-link frame projection and rejected duplicate links, modified or missing temporary rows and a complete export with pending tasks even when the ledger and manifest agree.
- Reproduced the lost file with a valid PNG after the materialized prefix. Added coverage for competing widths, late encoded data and dropped checkpoint ranges.
- Preserved edge lookup and rollback when many outputs share one receipt. Added a bounded bitmap for orphan detection during low-memory validation.
- Replayed the workload after each storage change. Counting every possible decode as evidence consumed capacity before later frames. Moved negative checks into bounded pages and recorded uncertain searches explicitly.
- Found that discovery groups could each reserve the same space. Shared the budget across groups and preserved ordered record receipts while removing redundant metadata.
- Tested a PNG crossing an input page and packet boundary, then checked both original source ranges and reverse packet queries. Checked an independent generated capture with a split ZIP header and PNG member, multiple worker counts, cache modes and a same-length file alteration.
- Injected a full SQLite database, a stale cursor, a deleted row, an altered cursor and a changed payload. Database exhaustion preserves the pending batch for retry. Damaged rows prevent a successful drain, checkpoint or interruption report.
- Exercised 65,536, 655,360 and 6,553,600 occurrences using two active partitions and two restores per run. The smaller partition received the second turn each time. The serialized queue stayed below 512 bytes. This checks scheduler state alone. Whole-job memory includes the graph and retained input.
- Tested 524,320 directed relationships covering 16,385 independent reports, as well as conflicting explanations, rollback, hash collisions and legacy reader limits.
- Decoded the exported gap map in the test suite. A prior implementation exposed only the digest of each bitmap outside the working Case.
- Generated a nine-packet TCP fixture carrying a ZIP with a PNG member. Identical retransmission preserved both files. Removing the middle packet recorded 58 missing bytes and a changed retransmission recorded one conflicting byte. In both damaged variants the evidence retained separate byte runs and neither expected file was published as intact.

- Reproduced a missing persistent CLI job, added durable plan and status handling, and rejected modified sources, a changed manifest, redirected parents and concurrent writers. Tested workspace restart with the shared cache unavailable.
- Killed a child process with a populated relational search. Reopened its SQLite checkpoint and compared the exact Case, restored cursor and work accounting with an uninterrupted run. Exercised truncated and oversized components, trailing bytes, extra blob data and the exact byte ceiling.
- Started at 103,898 graph links, rolled back an invalid last origin and committed both directions of the large report fixture. The resulting database contained 65,537 nodes and 136,669 links. Separate tests altered stored membership digests and checked duplicate limitation retention.
- Tested a four-session family, a late malformed record with a known position, 30,000 indexed frames, an oversized family and rollback on admission failure. A later sampling pass preserves a blocked application.
- Forged new Case identities and package hashes around altered disposition totals, overlap, missing bitmaps, redirected edges and unknown node references. These cases require semantic verification in addition to hashes.
- Observed the quota ledger synchronizing every few KiB while copying a database. Reproduced the repeated reservation with 32 writes and verified one reservation covers those writes while unused credit is released. Shared cache behavior remains independently tested.

### Baseline replay before private workspaces

The release binary ran with three workers, a 2 GiB tracked budget and cache reuse disabled. It completed the extraction in 307.59 seconds with peak resident memory of 662,284 KiB on the test host. No Case reported a memory stop. The optional TShark sandbox declined to run in this process environment. The findings below cover native recovery.

- Publication retained all 258 flow Cases and 27 grouped Cases. No evidence quota stopped a stage. The largest group retained 45,330 nodes and 578,068 logical links. The three previously affected groups linked all 25,290 surviving record layouts to parse receipts.
- The 881 paged intervals contained 8,086,056 occurrences. File checks returned 7,896,827 negatives, promoted 153 occurrences and left 189,076 transform searches inconclusive. The 15,045 published bitmaps reconciled with the counts and interval bounds. No occurrence in this queue was left unexamined.
- The 14 exported files matched the previous package by SHA-256 and length. All 47 previous origin descriptions and 49 direct ranges remained present. The new package added nine origin descriptions. Eight ordinal filenames changed, so comparisons use file digests and origin metadata.
- The result remains partial. The record stage reports 8,085,903 frame occurrences outside the materialized input set. This counts competing hypotheses, including repeated bytes. It does not measure missing packets or files. Search remained non-exhaustive in 87 flows and 19 groups. Rule application was incomplete in 15 groups. Report details were incomplete in 33 flows and seven groups.

The 2,121 diagnostics now include separate records for missing context and unfinished transforms. A file negative cannot certify record coverage. The release decision must consider the meaning of the counters and their evidence, since the diagnostic categories changed.

## What an examiner needs

| Examiner's question | Required behavior |
| --- | --- |
| Is this the same evidence? | Record source digest, length, capture metadata, tool build, parser versions and resolved analysis plan. Verify input identity on resume and independent replay. Record acquisition facts separately from operator annotations. |
| Where did these bytes come from? | Walk artifact → operation and parameters → ordered input spans → stream direction, flow, packet number and original byte offsets. Support the reverse query from a packet to every dependent result. Expose alternative origins and overlapping observations. |
| Can I rely on the file type? | Preserve the exact exported bytes and digest. Show declared type, signature, structural validation, contradictory markers and validation extent separately. Keep a damaged or ambiguous file downloadable as raw bytes. Any repair is a separate, labeled derivative with a byte-level change record. |
| What evidence is missing? | Show capture gaps, truncation, conflicting retransmissions, ambiguous ordering and unavailable sources. Never fill holes silently or certify a complete object using a selected hypothesis alone. |
| Did the tool finish looking? | Show the planned, visited, remaining and blocked ranges by Case, step and rule. Link each interruption to the last durable checkpoint and the action that can change its outcome. |
| Can another analyst verify this? | Provide an offline verification path using the package and original inputs, independent of the live workspace or a warm cache. Check hashes, references, coverage and deterministic replay. Hashes establish consistency. Source authenticity requires separate acquisition records. |

## What failed in the reference replay

The input had 7,190,005 bytes and 10,462 packet records. Ingest reached EOF. All 258 flow Cases and 27 grouped Cases reached the evidence sidecar. Recovery still returned partial status 3. Discovery inputs were incomplete in 40 flows and 8 groups. Searches were non-exhaustive in 87 flows and 19 groups. Report details were incomplete in 34 flows and 8 groups. These populations overlap.

The 1,324 recovery omission entries break down as follows. Each row counts diagnostic entries. A single entry can cover many occurrences, and downstream entries can share a cause.

| Entries | Where work stopped | Engineering response |
| ---: | --- | --- |
| 800 | Framing indexed 7,832,253 occurrences without individual analysis. 534 partitions scheduled just one occurrence each. | Persist the remainder of every partition and drain it fairly. |
| 272 | Existing transform discovery reported search or input limits. | Track the exact outstanding input and search boundaries independently of retained results. |
| 189 | Cross-session analysis, including 22 entries with exhaustive search and unresolved application. | Track application separately. Distinguish pending evidence, missing input, byte limits and work limits. |
| 36 | Record discovery searched part of its plan. | Continue deterministic candidate ranges with persisted pruning decisions. |
| 15 | Recursion reached depth four. | Keep a bounded plan and retain the frontier for an explicit extension. |
| 11 | Graph edge capacity stopped five assemblies, three record discoveries, two transforms and one transform discovery. | Store origin memberships once, page the graph and commit work with its evidence. |
| 1 | Learning excluded 55 eligible inputs from a sample. They were retained for application. | Record sample membership and verify actual application coverage separately. |

The frame count includes competing framing hypotheses. It cannot be interpreted as distinct packets, missing files or independent findings. The separate optional TShark sandbox limitation needs its own component status. Native completion cannot establish external parser coverage.

### Why memory tuning alone cannot fix this

The replay used a 2 GiB tracked recovery budget. Linux [automatic sizing](../crates/l2-cli/src/recovery_job/system_memory.rs) considers available memory and cgroup headroom. The budget reported by a run alone does not identify how it was selected. Graph limits are independent. The baseline [Case](../crates/l2-workbench/src/evidence/case/model.rs) stores whole vectors and permits 65,536 nodes and 131,072 edges. The [export buffer](../crates/l2-cli/src/export/processing/case_buffer.rs) can spill completed Cases after these limits have already applied.

One failure reported 103,898 edges used and one requested for 16,384 inputs. That leaves 27,174 slots. A [primary report](../crates/l2-cli/src/workbench/recovery_executor/record_discovery/report/execute.rs) using every distinct origin can need 16,384 input links plus 16,384 [canonical result links](../crates/l2-cli/src/workbench/recovery_executor/evidence/case_ops.rs). That example needs 5,594 more slots than remain. The one-edge diagnostic describes a failed insertion. It does not measure the whole rolled-back operation. Record the attempted batch, distinct members, relationships and failing resource before rollback.

Raising constants would move the failure to another table or queue. Adding a spill file only for frames leaves readers, checkpoints and reports dependent on a complete in-memory graph. Dropping relationships would prevent independent provenance checks.

## Proposed ownership and data flow

```text
Read-only capture ──► verified packet index ──► runs, gaps and conflicts
                                                        │
Frozen analysis plan ──► run scheduler ──► Case work ranges ◄──┐
                              │                │              │
                       resource permits   bounded readers     │
                                               ▼              │
                                    analysis workers          │
                                               ▼              │
                                    one writer per Case ──────┘
                                    commit evidence, new work
                                    and progress atomically
                                               │
                                    sealed Case snapshots
                                               ▼
                                  ordered package publisher
                                               ▼
                               independent verifier + reports
```

| Owner in Rust | Responsibility and boundary |
| --- | --- |
| [Workbench evidence](../crates/l2-workbench/src/evidence/mod.rs) | Introduce internal fallible reads by ID and bounded ordered pages for links, source spans and bytes. Provide a reference adapter for current small Cases. Keep legacy decoder limits. Separate persisted semantic IDs from row IDs and page offsets. |
| [Workbench storage](../crates/l2-workbench/src/store/mod.rs) | Reuse the SQLite dependency and store conventions for a separate recovery database per active Case. Own schema, validation, transactions, snapshot reads and integrity checks. Keep capture indexing independently reusable. |
| [Recovery coordinator](../crates/l2-workbench/src/recovery/model.rs) | Own semantic work keys, stage dependencies, result contracts and the rules for completion. Accept validated deltas. No database handles in parsing logic. |
| [CLI executor](../crates/l2-cli/src/workbench/recovery_executor/execution_state.rs) | Lease bounded pages, dispatch work, submit deltas and retry only classified recoverable conditions. Replace the Case-wide stop for local capacity events. |
| [Export](../crates/l2-cli/src/export/processing.rs) | Allocate run-wide resources, order Case outputs and publish a generation. Generate summary, machine-readable coverage and exit status from one sealed ledger. |

### Data model and invariants

- **Source and span.** Address source bytes by input digest, packet ordinal, captured offset and length. Check all bounds and arithmetic. Preserve observation order separately from reassembly order. Map derived intervals back through each operation, recording whole-input dependencies where exact byte mapping is impossible.
- **Occurrence and content.** A frame occurrence belongs to one run, direction, framing rule and ordinal. Fixed widths use a start, stride, count and explicit tail. Variable widths use a paged boundary index. Equal byte strings may share content. Contextual decisions retain every occurrence, including identical bytes in different sessions.
- **Provenance.** Store immutable ordered member lists with ordinal, origin ID and span. Bind each result to one or more lists with relation, status and reason. Use a reverse index. Share lists only after checking exact membership and order. Preserve repeated occurrences while exposing unique logical edges under the existing contract. Family subsets and later origins get their own bindings without changing prior receipts.
- **Work.** Key a unit by Case, plan, stage, input context, rule version and logical interval. Page size and worker ID never identify a finding. Store a disjoint cover of half-open intervals per stage. A split must cover the parent exactly. Unique keys prevent a retried batch from duplicating results, charges or child work.
- **Storage.** Start with bounded byte chunks in the same database transaction as their references. Reference the verified source for unchanged bytes. Store derived bytes only when needed for recovery or replay. Keep published evidence and temporary payloads separate. Protect case directories with owner-only permissions and explicit retention policies.

### How a page finishes

1. Freeze the semantic plan, including sampling, rule ordering, candidate limits and recursion policy. Record execution settings separately. While [profile sizing](../crates/l2-cli/src/workbench/recovery_executor/policy/profiles.rs) changes search breadth with memory, persist the resolved values. A change to the search space starts a linked plan revision.
2. Turn every [indexed partition](../crates/l2-cli/src/workbench/framing_materialize/service/paged.rs) into durable work before acknowledging its receipt. Give each active partition a bounded turn. Rotate across flows, cohorts and stages. Use stable tie-breakers for shared logical budgets. Avoid allocating one queued task per possible frame.
3. Read a window. Carry parser state, overlap bytes, partial records and ordering across pages. Make one page responsible for each start offset. Close a stream only at a real boundary. Persist cross-session grouping and deterministic sample selection before applying learned rules over all required inputs.
4. Workers compute bounded proposals. The writer checks the lease generation and expected cursor. In one transaction it validates references, writes results and origins, adds newly discovered ranges, charges counters, records an audit event and advances the cursor. A stale lease cannot commit. Stage large results in invisible chunks and publish only after validating the complete object.
5. On restart, verify source, plan, workspace generation, schema and stored integrity. Reclaim abandoned leases. A crash before commit replays the page. A crash after commit reads its successor. If commit status is uncertain, reopen and inspect the durable work key before retrying.
6. Seal only after every producer has closed and all dependent stages reconcile. A worker's empty queue alone cannot prove completion. A partial export may snapshot committed results with its exact outstanding ranges and generation.

### Coverage is a contract

For each stage and partition, prove that the planned domain equals the **disjoint union** of completed, pending, in-flight and blocked intervals. Verify identities and interval boundaries. Matching totals alone can hide duplicate work and a skipped page. A completed negative requires a recorded evaluation or a reproducible pruning proof. Keep out-of-plan observations visible separately. Never shrink a plan to erase pending work.

Report acquisition, reconstruction, input coverage, search, application, validation, detail retention and publication independently. A fully evaluated ambiguous file can coexist with complete execution. A negative search cannot stand in for unresolved application. Generate human-readable output, structured results and exit status from this same decision. Keep status 3 for incomplete required work. A failed integrity check invalidates the affected generation and must never be presented as an empty result.

| Condition | Automatic response | Examiner sees |
| --- | --- | --- |
| Page or queue pressure | Yield permits, reduce the batch, spill and retry. Bound retries and require progress. | Completed and pending intervals, high-water marks and resource used |
| One unit exceeds working memory | Use a streaming parser or bounded staged reader. Isolate an unsplittable operation and continue independent work. | Exact affected input, minimum known requirement and supported next action |
| Disk full or quota reached | Stop admitting writes to the affected volume. Roll back. Keep the last committed cursor even if a new status cannot be written. | A diagnostic outside the failed store, workspace location and safe resume instructions |
| Missing bytes or conflicting observations | Preserve available spans and alternate interpretations. Block only dependent conclusions. | Packet references and the specific missing or disputed extent |
| Plan or safety limit | Save continuation coordinates where available. Require a recorded plan revision for expanded scope. | Which limit bound the work and what remains untested |
| Changed input, corrupt page or stale checkpoint | Reject reuse. Quarantine the generation, retain previous good output and rebuild from verified inputs. | Integrity error with the failed check and affected scope |

### Resource and publication policy

Use the existing automatic memory resolver. Budget database caches, active readers, queues, staged results and publishing together across all workers. Track peak resident memory separately from allocations charged to the job. Meter disk usage on each volume including database journals, indexes, temporary sort files, old generations and publication headroom. Close idle shards and bound file descriptors. Enforce separate limits on untrusted lengths, decompression, recursion and total work. No unbounded retries.

Use a job-owned resumable workspace distinct from the optional cache. Keep `--no-cache` independent of explicit resume. Require a verified workspace for resume and never silently reuse one for a fresh extraction. Honor disposable runs without silently keeping payloads. Record a monotonic event sequence with input identity, processing version, changes to the plan, interruptions and publication receipts. Keep volatile times and host details outside deterministic evidence hashes.

Stream a new versioned evidence encoding in canonical order with bounded chunks and a digest manifest. Keep the [v6 reader](../crates/l2-workbench/src/evidence/published/format.rs) and offer legacy output only when representable. Validate references and hashes through the new reader before activation. Write a fresh generation, sync data and manifest, then atomically switch the published reference on the same filesystem. Retain the prior generation until activation succeeds. Version the [v4 checkpoint](../crates/l2-cli/src/workbench/recovery_executor/checkpoint/codec.rs) and [stage 36 cache](../crates/l2-cli/src/export/recovery_cache.rs) for the new semantics. Reject incompatible resume state explicitly. Never reconstruct a fictional cursor for old indexed-only work.

## Implementation order and release gates

Introduce the new path behind an internal migration switch. Use generated, non-sensitive fixtures with expected bytes, occurrence intervals and packet mappings computed by the fixture builder. Add the failing test for each slice before implementing it. Keep the current reader and small-Case oracle available until parity is established.

| Slice | First test that must expose the gap | Deliverable and merge gate |
| --- | --- | --- |
| 1. Measure the loss | Put the only valid object beyond the prefix selected by the [framing executor](../crates/l2-cli/src/workbench/recovery_executor/framing.rs). Verify a current run indexes its bytes but never schedules the required occurrence. | Record stage, exact interval, cause and dependency IDs. Show a machine-readable distinction between pending, blocked and evaluated. Keep this failing end-to-end expectation on the migration branch until slice 3. |
| 2. Persist the active graph | Start at 103,898 logical edges. Commit a full-origin report for 16,384 distinct inputs and query both relationship types in both directions. Repeat with a subset and repeated bytes. | Implement paged reads, transactional writes and shared origin lists. Exceed 65,536 nodes and 131,072 logical edges. Compare all fields to an independently generated oracle. A bad final link leaves no visible receipt. |
| 3. Finish the tail | Repeat slice 1 with a split header, records spanning three pages, duplicate payloads, a short tail and competing frame widths. Include an independent small flow. | Commit pending ranges and progress with each batch. Recover the exact artifact, digest and original spans. Drain every planned occurrence, including those producing no findings. Prove the small flow advances before the largest finishes. |
| 4. Finish downstream stages | Exhaust the learning sample, place a relevant occurrence outside the sample and cross a session boundary. Force a local quota during application. | Persist grouping, search cursors, dependencies and application outcomes. Produce the same findings under a frozen plan across page sizes and worker counts. Confirm a pending decision never becomes a negative. |
| 5. Survive interruption | Kill the process before and after commit, during staging and during publication. Inject disk exhaustion, stale leases, corruption and changed inputs. | Resume to identical canonical output with no missing or duplicated charges. Reject invalid inputs. Leave the last good package readable. Verify cache-disabled and disposable modes. |
| 6. Publish and independently verify | Exercise legacy and oversized Cases, reverse lookups, missing chunks, changed artifacts and a damaged file with a misleading extension. | Round-trip the new package without the workspace. Reject tampering. Preserve earlier supported outputs. Reconcile all reports with the sealed ledger. |
| 7. Promote the new default | Replay a fixed synthetic corpus and the reference workload with identical inputs and frozen policy. Measure elapsed time, peak RSS, database, journal and export bytes, open files, retries and throughput. | Require zero storage-induced omissions on provisioned runs, no unexplained loss of previously validated artifacts or origins, no pending work marked complete and a reason for every residual. Assess measured resource use before enabling by default. |

### What a successful recovery demonstration looks like

Generate a known binary object and place it across the last three frames of a synthetic stream. Vary the number of preceding frames so the first object byte falls before, on and after a page boundary. Choose a framing rule explicitly for the storage test, then exercise normal discovery separately. This isolates scheduling failures from recognition failures.

1. Capture the fixture builder’s expected digest, occurrence ordinals, packet IDs and offsets before running the tool. The assertion must verify the selected recovery path so a second extractor cannot hide a scheduling bug.
2. Interrupt after the first committed page. Inspect the partial package. It must list the unvisited suffix, identify the relevant rule and offer a valid resume point. A restart must not charge the first page twice.
3. Resume with fewer workers. Verify exact output bytes and trace them to the expected source packets in both directions. Recompute the package manifest without consulting the live database.
4. Repeat with a packet missing from the middle of the object, then with a conflicting retransmission. Preserve both observations in the conflict case. Report the affected ranges and distinguish an interpretation from verified contiguous evidence.

### Test matrix and stopping rules

- Extend the [paging tests](../crates/l2-cli/tests/workbench/framing_materialize/paged.rs), [coverage tests](../crates/l2-cli/tests/workbench/recovery_framing_discovery/budgets_and_receipts.rs) and [process interruption tests](../crates/l2-cli/tests/workbench/recovery_executor_checkpoint/relational_interrupt.rs). Put storage invariants in the [workbench evidence tests](../crates/l2-workbench/tests/evidence). Run the existing extraction suite before promotion.
- Check empty, single, exact-boundary, boundary-plus-one and multi-page ranges. Generate random split, retry and cancellation schedules against a small exhaustive model. Inject a duplicated range and a same-sized missing range to ensure totals cannot fool the verifier.
- Hold the analysis plan fixed. Compare one and multiple workers, cold and warm caches, uninterrupted and resumed runs, and constrained and generous memory. Compare canonical findings, negative proofs, provenance, validation and progress. Exclude timestamps and execution telemetry.
- Scale occurrence counts by 10× and 100× at fixed worker and page budgets. Require bounded live buffers, no growing in-memory membership index and no whole-Case load during resume, verification or publication. Flag any unexplained RSS growth. Reject a faster run that skipped work.
- Before release, reconcile all seven diagnostic groups above by stable input and rule identities. Separate newly reachable work from baseline work. A fall in omission count or an unchanged artifact count alone cannot establish correctness.

**First milestone** — An examiner can interrupt a constrained run, resume it, recover the only file from the last page and trace every byte back to the generated capture. The same run with a deliberately missing packet must expose the gap and withhold the complete-file claim.
