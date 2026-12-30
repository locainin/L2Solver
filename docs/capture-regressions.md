# Recovering collections across a capture

Use collection recovery when the evidence includes HTTP ranges, partial mail messages, file transfers or SQLite snapshots. It takes the original capture as its only evidence input. It does not read a solved case, witness script, expected digest or user-provided intermediate file.

## Start an investigation

```sh
l2solver investigate capture.pcap -o case
l2solver status case.job
l2solver resume case.job
l2solver verify case --source capture.pcap
l2solver unresolved case
```

The first command follows supported child captures automatically. Use `resume` after interruption. The private sibling `case.job` retains the plan, traversal checkpoints, child databases and sealed results. Publication copies those results into `case`. Both locations can contain sensitive evidence. Use `--workspace PATH` to choose another volume or `--disposable` to forgo restart. For one collection without recursive discovery use the workbench commands below.

```sh
l2solver workbench recover-collections capture.pcap -o objects --workspace objects.job
l2solver workbench recover-collections capture.pcap -o objects --resume objects.job
l2solver workbench recover-collections capture.pcap -o objects --verify
```

Use the second command after an interruption. A workspace records one private temporary index. Resume checks the job identity, source, destination and journal before removing the interrupted attempt. To inspect that scratch data without continuing, use `--resume objects.job --inspect-scratch`. Substitute `--clean-scratch` to remove only the owned attempt. The durable job and published evidence remain. These commands cannot infer ownership of anonymous staging directories left by older builds.

The updated collection workspace uses journal identity v5. Older jobs remain untouched. Use the original executable to resume an older job, or start a new job and destination with this build. The changed collection policy and receipts can also prevent byte-for-byte replay of results from earlier versions. Record the executable SHA-256 from `l2solver --version` with each investigation.

For `workbench recover-collections`, omit `--workspace` for a disposable run. Use an existing parent directory on Linux and distinct paths for the input, private job and published directory. Keep the original capture available for every invocation. The job and the output can contain sensitive content.

## Reading the result

- `report.json` pins the original capture by SHA-256. It counts indexed flows, retained bytes, unique archives and unique member contents. It records the receipt count and SHA-256. The `stages` map gives counts by operation and outcome. A blocked or inconclusive result or any transport packets outside the plan precludes a complete result.
- `receipts.jsonl` retains one ordered observation per line. A `flow` receipt accounts for the indexed transport packets. A negative result means this collection plan found no relevant input on that flow. Blocked entries identify individual limitations. The full source receipt counts packets outside the supported transport scope.
- A filename ending in `.zip` contains a validated archive, including a valid zero-entry ZIP. Supported methods include stored, DEFLATE, BZIP2 and ZIP LZMA. A `.body` file contains the exact bytes of an archive candidate whose validation could not finish. Check `distinct_unverified_bodies` and the blocked ZIP and member receipts. The reader addresses duplicate names by central-directory ordinal. It checks the corresponding local header, extent and member integrity independently. A `.download` file retains a selected non-ZIP HTTP download for capture discovery. A filename ending in `.bin` contains a validated member. The stem is the SHA-256 of the file bytes. Duplicate bytes share storage. Each origin and archive member position retains a separate receipt. No archive or transfer pathname is used as a filesystem path.
- Exit 0 means complete under this plan, 3 means a valid partial result and 1 means an operational or verification error. A successful replay adds `"verified": true` to stdout, prints a verdict on stderr and returns 3 if coverage is partial. The saved report remains unchanged. Look up the target in completed ZIP receipts and check the limitations independently.

For a database-derived archive, follow its `zip` record through `source.object`. The commit number, journal prefix length, object identifier and ordered blocks describe the selected revision. Follow remote block digests to `tar_member` rows and their transfer witnesses. Follow the database and journal hashes through `resource`, `decode` and `assembly` records to the HTTP or mail fragments. Each packet witness in a fragment lists packet number, frame offset, stream offset and length. Packet numbers start at one. Offsets start at zero. Repeated observations at the same offset support the same bytes.

`--verify` reconciles file inventory, digests, member order, block ranges, resource references, receipt counts and transport totals. It then rebuilds in private storage from the capture and compares all published files. The verifier shares the bounded ZIP parser with recovery. The qualification tests also use a separate ZIP reader. Keep a trusted copy of the original source digest and report when an independent identity check is required.

## Analysis and restart boundaries

1. A new durable job hashes the input and commits its initial cursor before the job directory becomes visible. Each run indexes and hashes the input. An interruption before the first flow page repeats indexing. The reader visits 128 indexed flows per transaction. TCP stream mappings retain retransmissions. Ambiguous generations and incomplete reconstructions carry limitations.
2. HTTP 206 responses use single or multipart byte ranges, including chunked bodies. Range assemblies require consistent lengths, agreement at every overlap and complete coverage. An opaque strong ETag groups only one host and request path. A 64-hex-digit validator can join mirrors of the same path only if the assembled SHA-256 equals that validator. Paired HTTP 200 responses are selected by ZIP signature, ZIP media type, request path or attachment filename. A filename alone cannot establish validity. See `stages.http_body.negative` for skipped responses and the corresponding receipts for reasons. For missing ranges or partial mail, `detail.missing` uses a start and exclusive end. HTTP byte offsets begin at zero and mail sequence numbers begin at one.
3. SMTP DATA transactions on a unique stream can supply `message/partial` parts. The reader accounts for dot stuffing, duplicate sequence positions and conflicting bytes. The supported journal attachment uses Base64, gzip and a `<name>.db-wal.gz` disposition. The corresponding database label is the final component of its request path. A name match is a proposed association. Only an unambiguous pair proceeds to checked replay.
4. Transfer requests are visited eight at a time. Passive FTP downloads and 512-byte octet-mode TFTP reads must have unambiguous, scoped peers and exact payload mappings. Valid gzip members contribute to one bounded decoded stream. The ustar reader validates the full archive before indexing regular files by content digest.
5. The job processes up to 16 assembly groups or journal associations per transaction. Every distinct journal gets a disposition, including a journal that lacks a database. Replay requires a unique pair. For each SQLite database it checks the base and validated WAL commit prefixes on separate private copies. Supported layouts use `assets` or `objects` and `blocks`. Block hashes, object lengths and ordering constrain each assembly. Each validated database state has its own transaction. An interruption may repeat work within one state.
6. The private SQLite job commits each cursor together with its observations and content. A chained digest covers the typed rows in each committed interval. Resume verifies that chain and the source and destination binding. After a crash during publication, an existing destination must match the sealed result. A failed comparison leaves the destination untouched.

The current plan bounds one assembled input or transform output to 16 MiB. It retains at most 65,536 files and 2 GiB of distinct output. Limits on reconstruction, WAL replay, ZIP inspection and receipt validation also apply. The generic `extract` plan and the collection plan have different outputs and scope. Use `verify-extract` for an extraction directory. Use the collection command with `--verify` for this directory.

## Following nested captures

The investigation checks downloaded bytes and validated members for PCAP and PCAPNG signatures, validates the capture structure and follows up to four nested ZIP, gzip or ustar layers. It also reads JSON fragment declarations with an unambiguous whole digest, part digest, offset and total length. A part must exist in the declaring archive. Supply `--fragment-map` for other field names or to constrain the interpretation. Supply four distinct JSON field names in order for the complete capture SHA-256, member SHA-256, zero-based byte offset and total capture length in bytes. For example, a manifest might contain `whole`, `chunk`, `start` and `size`. The hashes must be lowercase hex and the extents unsigned integers. Select fields based on the evidence format. No ticket, filename convention or expected target hash is needed.

```sh
l2solver workbench recover-collections input.pcap -o tree --fragment-map whole,chunk,start,size
l2solver workbench recover-collections input.pcap -o tree --fragment-map whole,chunk,start,size --verify
l2solver workbench search-collections tree
l2solver workbench search-collections tree 'literal text'
l2solver workbench search-collections tree --unresolved
```

Each parent groups declarations by capture digest across its verified member contents. Repeated observations must agree on all overlaps. A gap, conflicting bytes, invalid digest or unreadable capture blocks the branch. Complete child PCAP or PCAPNG files are published by digest alongside their analysis directories. The original collection is under `root/`. Follow `investigation.json` from child digest through parent, fragment archive and manifest ordinal to the parent's receipts and packet witnesses. Repeated child bytes share one analysis. Replay reconstructs the tree from the original capture and compares the full inventory.

Each capture has a private collection journal. A chained traversal checkpoint records completed work. Resume validates the input, job identity, child packages, traversal chain and saved limits. It reuses checked results and can repeat an interrupted step. The workbench exposes the same traversal with `--recursive` or `--fragment-map` and an optional `--workspace`.

The default traversal admits 256 captures including the root and eight levels below it. The default child limit is half the detected memory budget up to 256 MiB and the total allowance. The automatic total is a power of two up to 16 GiB, using at most a quarter of space after reserve on the more constrained volume. This is an admission limit for attempted child bytes. Databases, indexes, staging and published output also need space. The tree index has a 32 MiB ceiling. Use `--max-depth`, `--max-captures`, `--max-child-bytes`, `--max-total-bytes`, `--max-manifests` and `--max-members` at creation time. The last two default to 16,384 declarations and 65,536 member references per collection respectively. Capture reader and collection limits still apply. A blocked branch keeps the result partial.

### Extend a completed traversal

```sh
l2solver extend case.job -o deeper --max-depth 12
l2solver verify deeper --source capture.pcap
l2solver unresolved deeper --summary
l2solver unresolved deeper --status blocked
```

When a branch reaches the depth limit, stderr suggests a command for a new destination. Extension checks the old source, journal, traversal and publication before copying verified packages into an independent job. It preserves the old result and records the parent digests and package identities in `reuse.json`. It then revisits traversal decisions and analyzes newly reachable children. At least one limit must increase. Unspecified limits retain their saved values. Use `--new-workspace` to place the new job elsewhere. After an interruption use `l2solver resume deeper.job`. A disposable run has no saved job, so its depth hint uses a new investigation.

### Interpret unresolved evidence

`unresolved` lists blocked child branches first, followed by upstream failures, pending and inconclusive work, exclusions and routine negative HTTP observations. Directory and catalog inputs both accept `--status` and `--summary`. The investigation result also prints a `limitations` object. Compare `blocked_branches` with `blocked_upstream` and `blocked_transfer_observations`. A blocked transfer can prevent discovery of an as-yet unknown child. The counters count observations and cannot infer the number of undiscovered files. The transport counter counts excluded packets separately.

### Chunked HTTP evidence

The HTTP parser keeps independent per-direction counters for message metadata (256 entries including headers and trailers) and data chunk ranges (65,536). The zero-size terminator does not consume a data range. The receipt records observed counts, permitted counts and the terminal offset. Large bodies use several ordered receipts for their wire ranges and packet witnesses. Ordinary extraction records a reference to the message receipt when the chunk list would exceed inline node metadata. The payload digest and absolute packet offsets remain available.

When fast extraction encounters a single known-start response at the data-chunk limit, the framing receipt records `fast_http_chunk_limit`, the two supporting node IDs and the unparsed byte range. This leaves the original bytes available and the parser status incomplete. Normal and deep modes retain speculative wire framing. Increasing the search effort does not change the parser ceiling.

## Reading ordinary extraction limitations

Open `summary.txt` for component status and `limitations.txt` for recovery coverage and blocking issues. Repeated Case caveats share a reason, an observation count and a list of Case ordinals. These ordinals refer to Case headers in `evidence.jsonl.gz`, not packet numbers. Repeated observations in one Case contribute to the count. Each Case appears once in the range list. Raw evidence keeps the original statements.

## Search, trace and export

```sh
l2solver artifacts case
l2solver search case 'literal text'
l2solver index case -o catalog.sqlite
l2solver search catalog.sqlite '{"name":".txt","content":"literal text"}'
l2solver search catalog.sqlite '{"status":"blocked"}' --unresolved
l2solver provenance catalog.sqlite --artifact "$digest"
l2solver export case --artifact "$digest" -o recovered.bin
```

Use a lowercase SHA-256 from the observations for `digest`. Search accepts a single collection or a recursive tree and emits JSON Lines. A case-sensitive literal matches names, receipt metadata or member content. Offsets are in bytes. The separate SQLite catalog contains raw evidence and must live outside the published result. Protect it like the source. Index queries accept exact `stage`, `status`, `capture`, `sha256`, `archive` and `reason` filters and literal `name`, `content`, `metadata` and `text` filters. Export reads the published files, checks the digest and requires a new destination outside the case. Verify against the original source for a full replay.

## Inspect private storage

```sh
l2solver workspace list .
l2solver workspace inspect case.job
l2solver storage status case.job
l2solver workspace clean case.job --dry-run
l2solver workspace clean case.job
```

Status reads the last committed page and cursor of each available collection journal. A busy database or a journal awaiting recovery can show `cursor_unavailable`. This observation does not certify the commit chain. Resume validates the journal before continuing. For an ordinary extract job, `resume JOB --execution-memory-limit 2GiB` can change working memory without changing the search plan.

Cleanup locks the collection or investigation job and checks ownership before deleting interrupted temporary capture indexes. It preserves checkpoints, completed results and the original input. A successful run can therefore still have a large private job. Anonymous staging left by earlier versions has no trusted owner record.

## Compatibility

CLI 0.3.2 uses recovery stage 52, checkpoint version 15, collection job v5, investigation job v1 and search catalog v1. Record the executable digest with each case. Keep the producing executable for older workspaces and replay. Start a fresh job when changing incompatible versions. Rebuild derived search catalogs from the published evidence.

## Synthetic qualification

The example replays are optional. Both ordinary tests and `scripts/test-extraction.sh --qualification` run without these files. To replay the examples, set `L2_CAPTURE_FIXTURES` to the directory containing the four original captures and their supplied controls and run `scripts/test-extraction.sh --capture-regressions`. The original captures and derived cases stay outside the repository. The reader gets no target hint. The following digests are test assertions.

| Capture | Packets | Indexed flows | Distinct ZIPs | Target SHA-256 |
| --- | ---: | ---: | ---: | --- |
| Harbor | 54,071 | 2,448 | 1 | `6c92e6c353a796c187dd6adde2a567c5a03e470ae2d114d4c1f14f6c947ce80f` |
| Breakwater | 121,785 | 4,004 | 168 | `816e3244e71db70cd55eea7902feefacdee90609ad817ad52a2623c0a32f37be` |
| Undertow | 142,932 | 4,045 | 216 | `5bb0fc1cdded847c75028e1d556ae01c8ca195242635fafd695dcb0362d569b5` |
| Crosscurrent | 162,447 | 4,007 | 280 | `3440244dca67b4d57f5bd657d25271297744fe7207b86e1639e5e9383971b7d3` |

The collection plan recovered all four targets from the original capture bytes. No imported blocks, expected archive digest or selected flow numbers were supplied to recovery. A separate ZIP reader checked CRCs and compared all 1,996 member entries against the content-addressed output of the 665 distinct ZIPs. Those entry counts include repeated member bytes. Each collection report reproduced byte for byte on replay.

All four reports return exit 3. Harbor, Breakwater, Undertow and Crosscurrent had 15, 14, 12 and 13 blocked observations respectively. These include ranges lacking a strong entity tag and unresolved HTTP or mail observations. Another 1,260, 1,750, 1,960 and 1,960 packets respectively were outside the supported transports. Finding an expected archive does not clear these limitations.

Undertow's target is object 1 of `e8a86b93196591f99d`, commit 1 ending at byte 733,392. Crosscurrent's is object 13 of `555464ca02eb6a3522`, commit 2 ending at byte 1,359,632. Selecting only the final database state loses both targets.

The assisted controls exercise ordered 15-, 16- and full-input joins, Harbor's larger gzip and ZIP member accounting, valid and junk-suffixed gzip streams and the SMTP 256/257-line boundary. The paired retransmission tests use the ordinary extractor with fast, normal and deep profiles. All 24 combinations check the native HTTP body hash and provenance with the original repeats and with only identical repeats removed. The progress tests exercise bounded JSON snapshots and separate retention of cohort diagnostics. A separate test extracts the 209 original packets of Undertow flows 949 through 952. It compares one and four requested workers at 512 MiB, including all 177,796 selected record inputs, canonical evidence and artifact provenance.

The Harbor memory regression keeps all 1,850 original records of the last 40-flow group and checks 41 evidence Cases and 38 distinct HTTP body hashes at 512 MiB. The dense Harbor and Undertow tests consume live JSON progress under a 64 KiB per-line ceiling. A repeated cohort array, missing stream or oversized record fails qualification before a large log accumulates.

The dense Harbor regression keeps every packet of each of four IP pairs. For each pair it pins the subset PCAP and sorted artifact digests. It requires every flow and cohort Case, zero unexamined frame occurrences, zero omitted record inputs and independent source, output, interval and ledger verification. Inconclusive transform checks keep their separate dispositions.

| Harbor hosts in 10.44.2.0/24 | Flows | Original packets | Distinct body digests |
| --- | ---: | ---: | ---: |
| .10 and .27 | 5 | 189 | 5 |
| .10 and .28 | 8 | 265 | 8 |
| .10 and .32 | 4 | 124 | 4 |
| .5 and .28 | 130 | 5,482 | 124 |

In the five-flow fixture recovery stage 43 left 188,078 frame occurrences unexamined and omitted 94,804 record inputs. The 130-flow fixture exposed a second failure. Short directions consumed the shared graph before the first indexed page could run. The regression covers 6,280,686 indexed frames in the cohort. It also exercises the distinction between a negative file check and an inconclusive search that reached its region limit.

### Decoded FTP transfers

The fast-profile regression keeps the original observations from two Crosscurrent data connections. Independent TCP assembly, gzip decompression and Python tarfile reads established the ordered member offsets, lengths and digests. The test pins the PCAP digest, decoded archive digest and ordered table of members. It also requires source verification, complete frame accounting and zero omitted record inputs.

| Packets | Decoded bytes | Regular members | SHA-256 of decoded archive |
| ---: | ---: | ---: | --- |
| 304 | 440,320 | 51 | `b6bf821539074b98005675545304774a951a45107ab1d8db055e6488f1df07d6` |
| 473 | 645,120 | 73 | `d909957c8e88d26b628a44a17ca28b405581c4263246b03d220a37a4c35805d3` |

The larger archive has 100 possible fixed strides through 4,096 bytes. In a 2 GiB working budget, stage 48 reached 913,457 candidates and omitted 1,942,725 record inputs before completing the speculative search. Stage 49 accepted the native archive boundaries and recorded the policy in the evidence. It evaluated 8,453 candidates with zero omitted record inputs and zero unexamined frames. The automatic and fixed-budget runs produced identical compressed evidence. Both retained limitations and exited 3. The isolated transfer supplies blocks used by collection recovery. It does not by itself supply the complete target ZIP.

### Chunked downloads and recursive recovery

Release 0.3.1 recovered the expected body digest on 41 framing controls through both `investigate` and fast `extract`. Normal and deep extraction also matched the controls with 144, 249, 250 and 512 chunks. Each export passed replay against its capture. The 36 earlier collection controls also passed replay.

The following runs compared every capture and ZIP digest with an independent inventory. Each non-directory ZIP entry was read independently and compared byte for byte with its published member. Counts include each occurrence across captures.

| Investigation | Captures | ZIPs | Member entries |
| --- | ---: | ---: | ---: |
| Confluence | 13 | 487 | 1,756 |
| Archipelago | 113 | 2,082 | 6,082 |
| Abyss, extended from depth 8 to 12 | 22 | 549 | 1,785 |

The first two unresolved rows at depth eight in Abyss identified the blocked branches. Extension retained the original case, and resuming the new job reproduced the extended report. All three final results passed source verification. Each still reported six blocked HTTP range observations and 1,960 excluded transport packets. Matching the expected archive inventory does not establish full transport coverage.

The 0.3.2 recheck matched all 41 HTTP controls in both workflows and the 36 earlier collection controls. Across the three investigations it matched the same 3,118 ZIPs and 9,623 member entries. Extending Abyss reused 17 verified capture packages.

### Fast extraction at the HTTP chunk limit

The following stage 52 runs used four workers, JSON progress and no cache. Running the pair in both orders produced the same counts. Elapsed times include publication and exclude verification. Other jobs were running, so use the work counts for repeatable comparisons.

| Data chunks | Candidates | Validated artifacts | Recovery omissions | Elapsed seconds |
| ---: | ---: | ---: | ---: | ---: |
| 65,536 | 79 | 1 | 0 | 2.03 and 3.31 |
| 65,537 | 122 | 0 | 1 | 0.49 and 0.51 |

The earlier build evaluated 67,368 candidates on the over-limit capture. Stage 52 retained the incomplete response and recorded the omitted speculative search. The over-limit export returned 3. Both exports passed source, output hash, frame and ledger checks.

### Whole-capture ordinary extraction

Run `scripts/test-extraction.sh --full-captures` with the same fixture directory to test the general extractor against all four full PCAPs. This separate run can take hours. It requests four workers per capture with a frozen 512 MiB plan and 2 GiB working budget. It runs one capture at a time by default. Set `L2_CAPTURE_PARALLEL` to the desired number of simultaneous captures. To keep evidence, set `L2_CAPTURE_OUTPUT` to an existing private parent directory with several GiB available per capture. Each test creates a new directory inside that parent.

The checks include the known HTTP body with native provenance, original packet and flow counts, retained Case count, bounded progress lines, frame and record coverage, and verification against the original capture. The collection tests separately check the target ZIPs and their members.

In the stage 49 run, Harbor passed verification with 2,596 retained Cases and 1,326 artifacts. The largest JSON progress line was 14,777 bytes. The run had zero memory-limited Cases, zero unexamined frame occurrences and zero omitted record inputs. It returned 3 because searches remained bounded, including 1,140,258 inconclusive transform searches and 11 cohorts with incomplete rule application. The other three full general extraction runs were interrupted before verification. Their collection and isolated control results stand separately.

In a separate stage 51 run, Crosscurrent completed in 133.8 seconds with `--profile fast --jobs 4 --no-cache --progress json`, a 2 GiB memory budget and a temporary output directory on tmpfs. The Linux release build used 32 codegen units with LTO disabled. Peak resident memory was 298,656 KiB. The 447 progress lines totaled 6,591,849 bytes. The largest line was 15,692 bytes. Timing excludes verification and describes this run only.

Verification confirmed the source, output hashes, frame coverage, recovery ledger and task dispositions for 1,684 artifacts and 4,270 retained Cases. No Cases, framing inputs or record input frames were omitted. Extraction and verification returned 3 for a partial export. The fast plan recorded bounded learning samples, 194,015 inconclusive transform searches, incomplete rule application in 24 cohorts and incomplete report details in 27 Cases.

The stage 52 recheck took 141.9 seconds with the same fast profile, worker count, cache and progress settings. Other tests ran concurrently. The optional TShark pass was unavailable because the installed 5.0.1 build fell outside the qualified release lines. Native extraction again retained 4,270 Cases and exported 1,684 artifacts. Source, output hashes, frame coverage, ledger and task dispositions verified. The export remained partial.

The grouped `limitations.txt` contained 4,651 lines, down from 9,772 in the earlier report. The first individual recovery omission moved from line 90 to line 12. One entry summarized 4,089 authentication caveats. Counting the original observations in `evidence.jsonl.gz` independently gave the same total.
