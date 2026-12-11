// SPDX-License-Identifier: MIT
// Copyright (C) 2018-present icedland and contributors

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using Iced.Intel;
using Iced.Intel.BlockGraph;
using Xunit;

#nullable enable
namespace Iced.UnitTests.Intel.BlockGraphTests {
	public sealed class BlockGraphLifecycleTests {
		// Builds a stream with many reachable blocks: alternating conditional jumps create a
		// chain of small blocks, so cancellation at arbitrary points leaves pending work behind.
		static (byte[] data, ulong[] entries) BuildChain(int blockCount, ulong baseIP) {
			// Each block: jcc +4 (2 bytes, target 4 bytes ahead) ; ret(1) ; nop(1) -> target aligned.
			// block i at offset 4*i:
			//   74 02      jz i+1 (next 4i+2 +2 = 4i+4)
			//   C3         ret
			//   90         nop (part of next block's landing slot so no gaps in reachable bytes)
			// Last block: C3
			var data = new byte[blockCount * 4];
			for (int i = 0; i < blockCount - 1; i++) {
				data[4 * i] = 0x74;
				data[4 * i + 1] = 0x02;
				data[4 * i + 2] = 0xC3;
				data[4 * i + 3] = 0x90;
			}
			data[4 * (blockCount - 1)] = 0xC3;
			return (data, new ulong[] { baseIP });
		}

		[Fact]
		void Cancel_and_resume_emits_each_block_exactly_once() {
			const int blockCount = 200;
			var (data, entries) = BuildChain(blockCount, 0x10000);
			var regions = new[] { new CodeRegion(data, 0x10000) };
			var collected = new List<BlockInfo>();

			var cts = new CancellationTokenSource();
			var scanner = new BlockGraphScanner(regions, entries, 64, b => {
				lock (collected)
					collected.Add(b);
				if (collected.Count == 37)
					cts.Cancel();
			});
			var result = scanner.Scan(cts.Token);
			Assert.True((result & BlockGraphScanResult.Cancelled) != 0);
			int afterFirst = collected.Count;
			Assert.Equal(37, afterFirst);

			// Resume on the same instance with a fresh token.
			var result2 = scanner.Scan(CancellationToken.None);
			Assert.Equal(BlockGraphScanResult.Completed, result2);
			var allStarts = collected.Select(b => b.StartIP).ToArray();
			Assert.Equal(allStarts.Distinct().Count(), allStarts.Length);
			var manifest = ReferenceScanner.Run(regions, entries, 64);
			Assert.Equal(manifest.Blocks.Count, collected.Count);
		}

		[Fact]
		void Checkpoint_roundtrip_resumes_without_duplicates() {
			const int blockCount = 150;
			var (data, entries) = BuildChain(blockCount, 0x20000);
			var regions = new[] { new CodeRegion(data, 0x20000) };
			var first = new List<BlockInfo>();

			var cts = new CancellationTokenSource();
			var scanner = new BlockGraphScanner(regions, entries, 64, b => {
				first.Add(b);
				if (first.Count == 23)
					cts.Cancel();
			});
			scanner.Scan(cts.Token);
			Assert.Equal(23, first.Count);

			byte[] snapshot;
			using (var ms = new MemoryStream()) {
				scanner.Checkpoint.Save(ms);
				snapshot = ms.ToArray();
			}

			// Simulate a brand new process: reload checkpoint and finish with a different scanner.
			BlockGraphCheckpoint restored;
			using (var ms = new MemoryStream(snapshot))
				restored = BlockGraphCheckpoint.Load(ms, new[] { data.Length });

			var second = new List<BlockInfo>();
			var scanner2 = BlockGraphScanner.FromCheckpoint(regions, restored, 64, second.Add);
			var result = scanner2.Scan();
			Assert.Equal(BlockGraphScanResult.Completed, result);

			var all = first.Concat(second).Select(b => b.StartIP).ToArray();
			Assert.Equal(all.Distinct().Count(), all.Length);
			var manifest = ReferenceScanner.Run(regions, entries, 64);
			Assert.Equal(manifest.Blocks.Count, all.Length);
			Assert.Equal(manifest.Blocks.Count, scanner2.BlockCount);
		}

		[Fact]
		void Repeated_cancel_resume_cycles_cover_all_blocks_once() {
			const int blockCount = 120;
			var (data, entries) = BuildChain(blockCount, 0x30000);
			var regions = new[] { new CodeRegion(data, 0x30000) };
			var collected = new List<BlockInfo>();
			var scanner = new BlockGraphScanner(regions, entries, 64, null);

			// Cancel after 7, then 13, then 29 more blocks ... arbitrary cut points, always resuming.
			int[] cutPoints = { 7, 20, 49, 51, 90, 100 };
			int cut = 0;
			while (!scanner.Checkpoint.IsComplete) {
				var cts = new CancellationTokenSource();
				long limit = cut < cutPoints.Length ? cutPoints[cut++] : long.MaxValue;
				var partial = new List<BlockInfo>();
				var runner = BlockGraphScanner.FromCheckpoint(regions, scanner.Checkpoint, 64, b => {
					partial.Add(b);
					if (scanner.BlockCount + partial.Count >= limit)
						cts.Cancel();
				});
				var result = runner.Scan(cts.Token);
				collected.AddRange(partial);
				if ((result & BlockGraphScanResult.Cancelled) == 0)
					break;
			}
			var starts = collected.Select(b => b.StartIP).ToArray();
			Assert.Equal(starts.Distinct().Count(), starts.Length);
			var manifest = ReferenceScanner.Run(regions, entries, 64);
			Assert.Equal(manifest.Blocks.Count, starts.Length);
		}

		[Fact]
		void Region_switch_preserves_progress_per_region() {
			// Two regions, each its own chain. Cancel inside the first, then resume: first region
			// finishes and the second is scanned, with no block revisited.
			var (dataA, entriesA) = BuildChain(80, 0x1000);
			var (dataB, entriesB) = BuildChain(80, 0x80000);
			var regions = new[] { new CodeRegion(dataA, 0x1000), new CodeRegion(dataB, 0x80000) };
			var entries = entriesA.Concat(entriesB).ToArray();
			var collected = new List<BlockInfo>();

			var cts = new CancellationTokenSource();
			var scanner = new BlockGraphScanner(regions, entries, 64, b => {
				collected.Add(b);
				if (collected.Count == 50)
					cts.Cancel();
			});
			var result = scanner.Scan(cts.Token);
			Assert.True((result & BlockGraphScanResult.Cancelled) != 0);

			// Switch the active region set ordering (same data, same lengths) and resume via checkpoint.
			byte[] snapshot;
			using (var ms = new MemoryStream()) {
				scanner.Checkpoint.Save(ms);
				snapshot = ms.ToArray();
			}
			var restored = BlockGraphCheckpoint.Load(new MemoryStream(snapshot), new[] { dataA.Length, dataB.Length });
			var scanner2 = BlockGraphScanner.FromCheckpoint(regions, restored, 64, collected.Add);
			var result2 = scanner2.Scan();
			Assert.Equal(BlockGraphScanResult.Completed, result2);

			var starts = collected.Select(b => b.StartIP).ToArray();
			Assert.Equal(starts.Distinct().Count(), starts.Length);
			var manifest = ReferenceScanner.Run(regions, entries, 64);
			Assert.Equal(manifest.Blocks.Count, starts.Length);
		}

		[Fact]
		void Loading_checkpoint_with_wrong_region_lengths_throws() {
			var (data, entries) = BuildChain(10, 0x1000);
			var regions = new[] { new CodeRegion(data, 0x1000) };
			var scanner = new BlockGraphScanner(regions, entries, 64, null);
			scanner.Scan();
			using var ms = new MemoryStream();
			scanner.Checkpoint.Save(ms);
			ms.Position = 0;
			Assert.Throws<InvalidDataException>(() =>
				BlockGraphCheckpoint.Load(ms, new[] { data.Length + 16 }));
		}

		[Fact]
		void Entry_inside_no_region_is_rejected() {
			var regions = new[] { new CodeRegion(new byte[] { 0xC3 }, 0x1000) };
			Assert.Throws<ArgumentOutOfRangeException>(() =>
				new BlockGraphScanner(regions, new ulong[] { 0x9999 }, 64, null));
		}

		[Fact]
		void Overlapping_regions_are_rejected() {
			var regions = new[] {
				new CodeRegion(new byte[] { 0x90, 0x90 }, 0x1000),
				new CodeRegion(new byte[] { 0xC3 }, 0x1001),
			};
			Assert.Throws<ArgumentOutOfRangeException>(() =>
				new BlockGraphScanner(regions, new ulong[] { 0x1000 }, 64, null));
		}
	}
}
