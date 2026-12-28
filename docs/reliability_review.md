# Reliability review after v0.2.7

December 2026. This review covers the first-party CorgOS workspace, its boot and installation paths, host tools and verification gate. The team followed operations across components, looking for missed errors, incomplete outputs and work that could wait forever. The deepest checks targeted persistent changes and interruptible operations. Vendored dependencies, firmware internals and every individual hardware combination remain outside the review.

## Recovery results

The [memory disk](../corgos/fs/src/trace_disk.rs) records writes from the real filesystem and cache. [Replay](../corgos/fs/src/power_loss.rs) discards volatile state after each 512-byte sector and at flush boundaries, using issue order and descending block order within each batch. GPT has its own sector replay. Counts include repeated starting images and barrier boundaries. The counts describe coverage. They cannot estimate the likelihood of a real failure.

| Operation | Simulated cuts | Outcome after reopening |
| --- | ---: | --- |
| ext2 replacement over an existing file | 542 | 10 clean old, 104 clean new, 2 read-only old, 426 read-only new. All had a complete destination. The names occupied the same sector, different sectors or different directory blocks, with both orderings in the split cases. |
| ext2 reformat | 216 | 6 complete original filesystems, 14 complete reformats and 196 refused mounts. Reformat is destructive. Refusing to mount prevents using mixed metadata and does not recover the old contents. |
| FAT32 EFI file replacement | 456 | 392 old and 64 new, all byte-exact, with a separate file preserved. |
| FAT32 creation at a directory boundary | 226 | 192 absent and 34 complete. Both short and long names were exercised. No stale entry beyond the old directory end became visible. |
| GPT update | 136 | At least one complete copy survived. 64 needed the backup. Recovery may require external partition table repair. |

The 1,576 cuts assume atomic 512-byte sectors and a drive that honors completed flushes. They do not simulate loss of power on physical storage, partial writes inside one sector, or every possible device reordering. FAT may leak clusters and ext2 may need offline repair. A read-only result prevents further writes and counts separately from a successful writable boot.

[Rename rollback tests](../corgos/fs/tests/host_fs_tests/rename.rs) also use a disk that can commit a flush and then return an error. The rollback must restore allocation metadata before pointing the directory back at the old inode, then flush the restored name. If the metadata restoration itself fails, keeping the new destination avoids pointing at an invalid inode. A caller seeing this repeated failure should check the destination and expect recovery work.

The tests also changed individual bits in selected structural fields and allocation maps. Of 944 ext2 changes, 16 prevented mounting and 928 forced read-only access. All 2,784 tested GPT changes were rejected. Separate FAT tests cover bad and reserved markers, loops, short chains and a truncated table. These checks do not detect arbitrary corruption of user data.

## Bounded verification

The [checker](../formal/src/model_checker.rs) explores the reachable states of each model. Exceeding the state limit fails the test. The progress check asks whether every reachable state has a path to a valid completion (AG EF). An indefinitely unfair scheduler can still postpone that path.

| Operation | States | Transitions | Contract and scope |
| --- | ---: | ---: | --- |
| [ext2 file replacement](../formal/src/models/filesystem.rs) | 48 | 113 | Reopen each permitted durable image of a cached replacement. Require the complete old or new destination, an unchanged sibling, and a writable, complete new file after final flush. A damaged intermediate volume must refuse writes. |
| [FAT32 EFI replacement](../formal/src/models/filesystem.rs) | 72 | 205 | Check the loader and sibling under the same ordering assumptions. Require the complete new loader at completion. |
| [ICMP echo](../formal/src/models/network.rs) | 22 | 96 | Two callers share a destination and sequence, then one retries. Check that a retired request completes once, a stale reply cannot satisfy a retry and the callers can finish after loss, reset or delayed delivery. |

For each filesystem, a production operation through a 16-block cache supplies ten changed sector writes. A state records which writes reached stable media. Each sector can become durable in any order consistent with flushes and earlier writes to that sector. Every permitted ordering for those traces is covered. Omitting either of the first two flushes in either model must yield a counterexample. The search cap is 4,096 states per model.

The network model abstracts packet delivery and uses the production deadline. It must find counterexamples when timeout, distinct request identity or retirement is removed. The search cap is 256 states. A separate test drives two in-memory production Ethernet stacks through 250 schedules. These include duplicate replies, uncollected replies and packets delivered one nanosecond before, at and after the deadline. Identifier wraparound, kernel IPC, hardware, arbitrary numbers of clients and other protocols need separate models.

To reproduce the bounded checks and interruption tests, run the following from the repository root.

```sh
cargo test --release --frozen -p corgos_formal models::filesystem -- --nocapture
cargo test --release --frozen -p corgos_formal models::network -- --nocapture
cargo test --frozen -p corgos_fs --lib -- --nocapture --test-threads=1
cargo test --frozen -p corgos_fs --test host_fs_tests rename
```

### Next operations to formalize

1. **Directory and allocation changes.** Start with two names, two live inodes and one free block. Explore create, link, unlink, truncate and rename while a reader holds an old descriptor. Check link counts, no references to free blocks and no reuse while a descriptor still owns the inode. Repeat on split directory records and during failed rollback.
2. **Request ownership.** Extend the echo model to DNS and socket operations. Interleave cancellation, timeout, disconnect, server restart and reuse of a descriptor. Require one terminal result per caller, no reply to a later generation and release of every queue slot. Check progress with explicit assumptions about timers and scheduling.
3. **End-to-end download.** Compose a two-chunk transfer with the file publication model. Interrupt at each receive, partial write, flush and rename. Permit resuming only at the persisted offset. A full response to a range request must restart from byte zero. A failed length or digest check must leave the prior file available. Use the guest download cases as concrete traces.
4. **Transport and recovery.** Start with a small send window and bounded sequence numbers. Check ordered delivery, duplicates, reordering, loss, shutdown and bounded buffer ownership. Use a separate fairness assumption for eventual delivery. Replay counterexamples on the production stack and retain them as tests.

## What changed during review

| Area | Finding and repair | Evidence |
| --- | --- | --- |
| Storage and installer | The old ext2 inode could be released before the directory switch reached disk. Five early cuts preserved only the staged copy. The replacement now switches the destination in place and orders reclamation after publication. Formatting publishes the superblock last. FAT prepares data and directory space before publication. GPT writes and flushes its backup before changing the primary copy. | In-memory recovery suites above, [internal disk boots](../tools/test_internal_storage.py) and [Live install](../tools/test_live_install.py) with disposable images. |
| Desktop, shell and tools | Stale text saves and failed copies could replace or discard data. Editors share staged saves. Cut checks both files before removing the source. Pipeline tools now handle partial transfers and report errors. Archive, jail and ISO extraction share per-file staging. A whole archive is still a sequence of updates. | [Userland guest](../tools/test_userland.py), shell and console runs, and 1,023 truncation points in the archive member test. |
| Network, packages and Git | Lost pings could block later work. Transfers could accept incomplete replies. Clients share transport adapters. Package downloads stage, verify and publish, including retries when the server ignores a range. Git ignore parsing and staging have interoperability tests. | [Local peer tests](../tools/test_net_tools.py) for ping, DNS, package retries and iperf3. Host network and Git tests. |
| Audio and calls | Independent playback sources need simultaneous mixing. A voice call must handle mute, a listening peer and device release. | Synthetic [Bark and DOOM](../tools/test_bark_doom.py), [recorder](../tools/test_mic.py), [voice](../tools/test_voice.py) and [Element](../tools/test_element_guest.py) fixtures. |
| Kernel, boot, devices and build | Interrupted reads could advance state. Debug USB writes could wrap into pending bytes. The build could accept a partial sysroot. Pipe operations now share checked state changes. USB tracks outstanding bytes and descriptors. The gate and builder share cache validation. | Hosted IPC, pipe, device, debugger and [build tests](../tools/test_build_tools.py), plus [live guest verification](../tools/verify_all.py). |

## Verification record

The 74 filesystem unit tests, 10 focused rename tests and 113 formal-suite tests each passed twice after their final fixes. The interruption counts matched across runs. The rename tests are part of the 33-test host filesystem suite. The formal-suite count includes hosted code tests as well as model checks.

On disposable x86-64 guests, both AHCI and NVMe passed legacy root selection, a pinned root and a missing root identifier. The Live installer refused a full disk and a full EFI partition, booted the installed image, selected partition 33, preserved Windows and GRUB on a shared EFI partition, booted USB without changing the other disk and exercised one-boot recovery. These runs exercise particular guest images. They do not establish recovery on a physical laptop.

On x86-64 and AArch64, package downloads resumed after disconnection, restarted when the server ignored a range and kept the previous contents after a bad digest. Audio output contained overlapping Bark players and overlapping game effects with a Bark tone in separate consoles. Both runs recorded zero underruns. The microphone tests used synthetic input, including the encrypted Element call. No live microphone was needed.

Two matching runs with no new failure establish convergence for the repeated cases. A new layout, workload, device or scheduling assumption can expose additional failures.
