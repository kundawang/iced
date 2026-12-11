// SPDX-License-Identifier: MIT
// Copyright (C) 2018-present iced project and contributors

using System;
using System.Collections.Generic;
using System.Linq;
using Iced.Intel;
using Iced.Intel.BlockGraph;
using Xunit;
using Xunit.Abstractions;

#nullable enable
namespace Iced.UnitTests.Intel.BlockGraphTests {
	public sealed class BlockGraphPerformanceTests {
		const int SixteenMiB = 16 * 1024 * 1024;
		const int TileSize = 16;
		// Acceptance gate: median of 3 full scans <= 2 s; block-state extra memory <= 4 MiB.
		const double MaxMedianSeconds = 2.0;
		const long MaxBlockStateBytes = 4L * 1024 * 1024;

		readonly ITestOutputHelper output;

		public BlockGraphPerformanceTests(ITestOutputHelper output) => this.output = output;

		// One 16-byte tile: 4 reachable blocks, all branch targets landing on real instruction
		// boundaries, dense control flow (conditional, return, call, unconditional).
		//   0:  74 02                 jz   +2         (block A: cond, target 4, fallthrough 2)
		//   2:  C3 90                 ret; nop pad    (block B)
		//   4:  E8 06 00 00 00        call +6 -> 0xF  (block C: call, continues)
		//   9:  EB 05                 jmp  +5 -> 0x10 (block D, end of tile)
		//   B:  90 90 90 90           nop padding (not a reachable start)
		//   F:  C3                    ret             (call target, block E)
		static readonly byte[] Tile =
			HexUtils.ToByteArray("7402" + "C390" + "E806000000" + "EB05" + "90909090" + "C3");

		internal static byte[] BuildDenseBlob() {
			Assert.Equal(TileSize, Tile.Length);
			var blob = new byte[SixteenMiB];
			for (int off = 0; off < SixteenMiB; off += TileSize)
				Array.Copy(Tile, 0, blob, off, TileSize);
			// The final tile's forward edges point one byte past the blob: they become external
			// edges, which the scanner must handle without throwing.
			return blob;
		}

		[Fact]
		public void Dense_16MiB_scan_meets_time_and_memory_gates() {
			bool runHeavy = Environment.GetEnvironmentVariable("ICED_RUN_HEAVY_TESTS") == "1";
			if (!runHeavy) {
				output.WriteLine("Heavy 16 MiB scan skipped (set ICED_RUN_HEAVY_TESTS=1 to enable).");
				return;
			}

			var blob = BuildDenseBlob();
			var regions = new[] { new CodeRegion(blob, 0x10000) };
			var entries = new ulong[] { 0x10000 };

			// Warmup + JIT, discarded.
			ScanOnce(regions, entries, collect: false);

			var seconds = new double[3];
			long allocated = 0;
			for (int i = 0; i < 3; i++) {
				GC.Collect();
				GC.WaitForPendingFinalizers();
				long before = GC.GetTotalAllocatedBytes(true);
				var sw = System.Diagnostics.Stopwatch.StartNew();
				long blocks = ScanOnce(regions, entries, collect: false);
				sw.Stop();
				allocated = GC.GetTotalAllocatedBytes(true) - before;
				seconds[i] = sw.Elapsed.TotalSeconds;
				output.WriteLine($"run {i + 1}: {sw.Elapsed.TotalMilliseconds:F1} ms, blocks={blocks}, alloc={allocated / 1024.0 / 1024.0:F3} MiB");
			}
			Array.Sort(seconds);
			double median = seconds[1];
			output.WriteLine($"median: {median * 1000:F1} ms (gate {MaxMedianSeconds * 1000:F0} ms)");

			Assert.True(median <= MaxMedianSeconds, $"median scan {median:F3}s exceeds {MaxMedianSeconds}s");
			// The input-sized allocation is the packed 2-bit map: exactly length/4 bytes. Any
			// additional allocation is small per-scan object overhead (decoder, reader, lists).
			const long objectOverheadSlack = 64 * 1024;
			Assert.True(allocated <= MaxBlockStateBytes + objectOverheadSlack,
				$"allocation {allocated} exceeds map budget {MaxBlockStateBytes} plus {objectOverheadSlack} slack");

			// Structural assertion: map size is exactly one quarter of the input, and it is the
			// only allocation that scales with input size.
			long expectedMapBytes = SixteenMiB / 4L;
			var scanner = new BlockGraphScanner(regions, entries, 64, null);
			long mapWords = scanner.Checkpoint.Regions[0].Map.Length;
			Assert.Equal(expectedMapBytes, mapWords * 4);
			Assert.True(mapWords * 4 <= MaxBlockStateBytes);
		}

		[Fact]
		void Dense_blob_small_sample_matches_reference() {
			// Same tile shape, small enough to cross-check against the independent manifest.
			var small = new byte[TileSize * 24];
			for (int off = 0; off < small.Length; off += TileSize)
				Array.Copy(Tile, 0, small, off, TileSize);
			var regions = new[] { new CodeRegion(small, 0x10000) };
			var entries = new ulong[] { 0x10000 };

			var blocks = new List<BlockInfo>();
			var calls = new List<CallInfo>();
			var scanner = new BlockGraphScanner(regions, entries, 64, blocks.Add, calls.Add);
			var result = scanner.Scan();
			Assert.Equal(BlockGraphScanResult.Completed, result);
			Assert.DoesNotContain(blocks, b => b.Error != DecoderError.None);

			var manifest = ReferenceScanner.Run(regions, entries, 64);
			Assert.Equal(manifest.Blocks.Count, blocks.Count);
			Assert.Equal(manifest.Calls.Count, calls.Count);
			foreach (var refBlock in manifest.Blocks) {
				var actual = blocks.First(b => b.StartIP == refBlock.StartIP);
				Assert.Equal(refBlock.EndIP, actual.EndIP);
				Assert.Equal(refBlock.EndKind, actual.EndKind);
				Assert.Equal(refBlock.DirectTarget, actual.DirectTarget);
				Assert.Equal(refBlock.DirectTargetIsExternal, actual.DirectTargetIsExternal);
				Assert.Equal(refBlock.FallThrough, actual.FallThrough);
				Assert.Equal(refBlock.FallThroughIsExternal, actual.FallThroughIsExternal);
			}
		}

		static long ScanOnce(IList<CodeRegion> regions, ulong[] entries, bool collect) {
			var scanner = new BlockGraphScanner(regions, entries, 64, collect ? new Action<BlockInfo>(_ => { }) : null);
			var result = scanner.Scan();
			Assert.True((result & BlockGraphScanResult.Cancelled) == 0);
			return scanner.BlockCount;
		}
	}
}
