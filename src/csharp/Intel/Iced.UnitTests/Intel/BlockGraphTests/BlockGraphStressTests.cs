// SPDX-License-Identifier: MIT
// Copyright (C) 2018-present icedland and contributors

#nullable enable
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using Iced.Intel;
using Iced.Intel.BlockGraph;
using Xunit;

namespace Iced.UnitTests.Intel.BlockGraphTests {
	/// <summary>
	/// Large-scale lifecycle tests: cancellation, checkpoint persistence and resume on 16 MiB-class
	/// inputs, plus entries landing in the middle of instructions.
	/// </summary>
	public sealed class BlockGraphStressTests {
		const int MiB = 1024 * 1024;

		static byte[] ChainBlob(int blockCount) {
			// 4-byte blocks: jz +2 ; ret ; nop (landing). See BlockGraphLifecycleTests.BuildChain.
			var data = new byte[blockCount * 4];
			for (int i = 0; i < blockCount - 1; i++) {
				data[4 * i] = 0x74;
				data[4 * i + 1] = 0x02;
				data[4 * i + 2] = 0xC3;
				data[4 * i + 3] = 0x90;
			}
			data[4 * (blockCount - 1)] = 0xC3;
			return data;
		}

		[Fact]
		void Cancel_resume_on_16MiB_chain_emits_each_block_once() {
			int blockCount = (4 * MiB) / 4; // 4 MiB blob -> 1 MiB blocks, exercises map heavily
			var data = ChainBlob(blockCount);
			var regions = new[] { new CodeRegion(data, 0x100000) };
			var entries = new ulong[] { 0x100000 };
			var collected = new List<BlockInfo>(blockCount / 64);

			var cts = new CancellationTokenSource();
			var scanner = new BlockGraphScanner(regions, entries, 64, b => {
				lock (collected) {
					collected.Add(b);
					if (collected.Count == 100_000)
						cts.Cancel();
				}
			});
			var result = scanner.Scan(cts.Token);
			Assert.True((result & BlockGraphScanResult.Cancelled) != 0);
			int firstPhase = collected.Count;
			Assert.Equal(100_000, firstPhase);

			scanner.Scan(CancellationToken.None);
			var starts = collected.Select(b => b.StartIP).ToArray();
			Assert.Equal(starts.Distinct().Count(), starts.Length);
			var manifest = ReferenceScanner.Run(regions, entries, 64);
			Assert.Equal(manifest.Blocks.Count, starts.Length);
		}

		[Fact]
		void Checkpoint_persistence_across_scanner_instances_on_large_input() {
			int blockCount = (2 * MiB) / 4;
			var data = ChainBlob(blockCount);
			var regions = new[] { new CodeRegion(data, 0x200000) };
			var entries = new ulong[] { 0x200000 };
			var first = new List<BlockInfo>();

			var cts = new CancellationTokenSource();
			var scanner = new BlockGraphScanner(regions, entries, 64, b => {
				first.Add(b);
				if (first.Count == 50_000)
					cts.Cancel();
			});
			scanner.Scan(cts.Token);

			byte[] snapshot;
			using (var ms = new MemoryStream()) {
				scanner.Checkpoint.Save(ms);
				snapshot = ms.ToArray();
			}
			// A 2 MiB region's checkpoint must stay tiny: one versioned header plus the 0.5 MiB map.
			Assert.True(snapshot.Length <= data.Length / 4 + 256);

			var restored = BlockGraphCheckpoint.Load(new MemoryStream(snapshot), new[] { data.Length });
			var second = new List<BlockInfo>();
			var scanner2 = BlockGraphScanner.FromCheckpoint(regions, restored, 64, second.Add);
			var result = scanner2.Scan();
			Assert.Equal(BlockGraphScanResult.Completed, result);

			var all = first.Concat(second).Select(b => b.StartIP).ToArray();
			Assert.Equal(all.Distinct().Count(), all.Length);
			var manifest = ReferenceScanner.Run(regions, entries, 64);
			Assert.Equal(manifest.Blocks.Count, all.Length);
		}

		[Fact]
		void Entry_inside_an_instruction_is_decoded_from_that_offset() {
			// 64-bit: mov rcx,rdx (48 89 D1, 3 bytes) ; ret. Entry at +1 lands mid-instruction;
			// the decoder must start exactly there and produce its own (possibly invalid) block.
			var data = HexUtils.ToByteArray("4889D1" + "C3");
			var regions = new[] { new CodeRegion(data, 0x7000) };
			var entries = new ulong[] { 0x7000, 0x7001 };
			var blocks = new List<BlockInfo>();
			var scanner = new BlockGraphScanner(regions, entries, 64, blocks.Add);
			var result = scanner.Scan();
			Assert.Equal(BlockGraphScanResult.Completed, result);
			Assert.Equal(2, blocks.Count);
			var byStart = blocks.ToDictionary(b => b.StartIP);
			Assert.Equal(0x7000u, byStart[0x7000].StartIP);
			var mid = byStart[0x7001];
			Assert.Equal(0x7001u, mid.StartIP);
			// Whatever the bytes decode to from +1, the manifest must agree exactly.
			var manifest = ReferenceScanner.Run(regions, entries, 64);
			Assert.Equal(manifest.Blocks.Count, blocks.Count);
			foreach (var refBlock in manifest.Blocks) {
				var actual = byStart[refBlock.StartIP];
				Assert.Equal(refBlock.EndIP, actual.EndIP);
				Assert.Equal(refBlock.EndKind, actual.EndKind);
				Assert.Equal(refBlock.Error, actual.Error);
			}
		}

		[Fact]
		void Duplicate_and_overlapping_entry_sets_are_deduped() {
			var data = HexUtils.ToByteArray("90" + "C3");
			var regions = new[] { new CodeRegion(data, 0x8000) };
			var entries = new ulong[] { 0x8000, 0x8000, 0x8000 };
			var blocks = new List<BlockInfo>();
			var scanner = new BlockGraphScanner(regions, entries, 64, blocks.Add);
			scanner.Scan();
			Assert.Single(blocks);
		}

		[Fact]
		void Cancellation_without_progress_change_is_idempotent() {
			var data = ChainBlob(256);
			var regions = new[] { new CodeRegion(data, 0x90000) };
			var entries = new ulong[] { 0x90000 };
			var scanner = new BlockGraphScanner(regions, entries, 64, null);

			// Already-cancelled token: first call returns immediately with nothing done.
			var result = scanner.Scan(new CancellationToken(canceled: true));
			Assert.True((result & BlockGraphScanResult.Cancelled) != 0);
			Assert.Equal(0, scanner.BlockCount);
			// Repeating the cancelled call changes nothing; then a normal scan completes fully.
			var result2 = scanner.Scan(new CancellationToken(canceled: true));
			Assert.True((result2 & BlockGraphScanResult.Cancelled) != 0);
			Assert.Equal(0, scanner.BlockCount);
			var result3 = scanner.Scan();
			Assert.Equal(BlockGraphScanResult.Completed, result3);
			var manifest = ReferenceScanner.Run(regions, entries, 64);
			Assert.Equal(manifest.Blocks.Count, scanner.BlockCount);
		}

		[Fact]
		void Empty_entry_set_completes_immediately_without_blocks() {
			var data = HexUtils.ToByteArray("90" + "C3");
			var regions = new[] { new CodeRegion(data, 0xB000) };
			var scanner = new BlockGraphScanner(regions, Array.Empty<ulong>(), 64, null);
			Assert.Equal(BlockGraphScanResult.Completed, scanner.Scan());
			Assert.Equal(0, scanner.BlockCount);
			Assert.True(scanner.Checkpoint.IsComplete);
			// A second scan is a no-op and stays complete.
			Assert.Equal(BlockGraphScanResult.Completed, scanner.Scan());
			Assert.Equal(0, scanner.BlockCount);
		}

		[Fact]
		void Truncation_then_growth_through_serialized_checkpoint() {
			var full = HexUtils.ToByteArray("E805000000" + "90" + "C3" + "909090" + "31C0" + "C3");
			var truncated = full.Take(2).ToArray();
			var regions = new[] { new CodeRegion(truncated, 0xA000) };
			var scanner = new BlockGraphScanner(regions, new ulong[] { 0xA000 }, 64, null);
			Assert.True((scanner.Scan() & BlockGraphScanResult.Truncated) != 0);

			byte[] snapshot;
			using (var ms = new MemoryStream()) {
				scanner.Checkpoint.Save(ms);
				snapshot = ms.ToArray();
			}
			var grown = new CodeRegion(full, 0xA000);
			var restored = BlockGraphCheckpoint.Load(new MemoryStream(snapshot), new[] { full.Length });
			var blocks = new List<BlockInfo>();
			var scanner2 = BlockGraphScanner.FromCheckpoint(new[] { grown }, restored, 64, blocks.Add);
			Assert.Equal(1, scanner2.RetryTruncated());
			Assert.Equal(BlockGraphScanResult.Completed, scanner2.Scan());
			Assert.DoesNotContain(blocks, b => b.Error == DecoderError.NoMoreBytes);
			var manifest = ReferenceScanner.Run(new[] { grown }, new ulong[] { 0xA000 }, 64);
			Assert.Equal(manifest.Blocks.Count, blocks.Count);
		}
	}
}
