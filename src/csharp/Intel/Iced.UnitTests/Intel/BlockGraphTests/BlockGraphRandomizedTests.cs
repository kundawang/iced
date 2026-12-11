// SPDX-License-Identifier: MIT
// Copyright (C) 2018-present icedland and contributors

#nullable enable
using System;
using System.Collections.Generic;
using System.Linq;
using Iced.Intel;
using Iced.Intel.BlockGraph;
using Xunit;

namespace Iced.UnitTests.Intel.BlockGraphTests {
	/// <summary>
	/// Randomized differential testing: feed many pseudo-random blobs and entry sets through both
	/// the production scanner and the independent reference manifest and require exact equality.
	/// </summary>
	public sealed class BlockGraphRandomizedTests {
		// Instructions whose relative targets stay inside a small window, so random streams still
		// produce plenty of in-region edges. Each entry: (bytes, length, flow).
		sealed record Op(byte[] Bytes, bool Terminates, bool Conditional);

		static readonly Op[] Ops64 = {
			new(new byte[]{0x90}, false, false),                 // nop
			new(new byte[]{0x31,0xC0}, false, false),            // xor eax,eax
			new(new byte[]{0x48,0x89,0xD1}, false, false),       // mov rcx,rdx
			new(new byte[]{0xC3}, true, false),                  // ret
			new(new byte[]{0xFF,0xE0}, true, false),             // jmp rax (indirect)
			new(new byte[]{0x0F,0x0B}, true, false),             // ud2
			new(new byte[]{0xCD,0x29}, true, false),             // int 0x29
			new(new byte[]{0x74,0x02}, false, true),             // jz +2
			new(new byte[]{0x75,0x02}, false, true),             // jnz +2
			new(new byte[]{0xEB,0x04}, true, true),              // jmp +4
			new(new byte[]{0xE8,0x03,0x00,0x00,0x00}, false, false), // call +3
		};

		[Theory]
		[InlineData(64, 42)]
		[InlineData(64, 1337)]
		[InlineData(64, 99)]
		[InlineData(32, 7)]
		[InlineData(16, 5)]
		void Random_blobs_match_reference(int bitness, int seed) {
			var rng = new Random(seed);
			for (int iteration = 0; iteration < 40; iteration++) {
				int size = rng.Next(16, 400);
				var blob = new byte[size];
				// Fill with whole ops placed back to back where they fit; tail gets random bytes
				// so some runs contain truncation/invalid encodings too.
				int pos = 0;
				while (pos < size) {
					var op = Ops64[rng.Next(Ops64.Length)];
					if (pos + op.Bytes.Length > size)
						break;
					Array.Copy(op.Bytes, 0, blob, pos, op.Bytes.Length);
					pos += op.Bytes.Length;
				}
				while (pos < size)
					blob[pos++] = (byte)rng.Next(256);

				var baseIP = (ulong)(0x10000 + iteration * 0x1000);
				int entryCount = rng.Next(1, 5);
				var entries = new ulong[entryCount];
				for (int i = 0; i < entryCount; i++)
					entries[i] = baseIP + (ulong)rng.Next(size);
				var regions = new[] { new CodeRegion(blob, baseIP) };

				var blocks = new List<BlockInfo>();
				var calls = new List<CallInfo>();
				var scanner = new BlockGraphScanner(regions, entries, bitness, blocks.Add, calls.Add);
				var result = scanner.Scan();

				var manifest = ReferenceScanner.Run(regions, entries, bitness);
				Assert.Equal(manifest.Blocks.Count, blocks.Count);
				Assert.Equal(manifest.Calls.Count, calls.Count);
				var actual = blocks.ToDictionary(b => b.StartIP);
				foreach (var refBlock in manifest.Blocks) {
					Assert.True(actual.TryGetValue(refBlock.StartIP, out var blk));
					Assert.Equal(refBlock.EndIP, blk!.EndIP);
					Assert.Equal(refBlock.EndKind, blk.EndKind);
					Assert.Equal(refBlock.Error, blk.Error);
					Assert.Equal(refBlock.DirectTarget, blk.DirectTarget);
					Assert.Equal(refBlock.DirectTargetIsExternal, blk.DirectTargetIsExternal);
					Assert.Equal(refBlock.FallThrough, blk.FallThrough);
					Assert.Equal(refBlock.FallThroughIsExternal, blk.FallThroughIsExternal);
				}
				var actualCalls = calls.Select(c => (c.CallIP, c.TargetIP, c.ReturnIP, c.TargetIsExternal)).ToHashSet();
				foreach (var rc in manifest.Calls)
					Assert.Contains((rc.CallIP, rc.TargetIP, rc.ReturnIP, rc.TargetIsExternal), actualCalls);

				// Every reported block start must be unique and within the region.
				Assert.Equal(blocks.Count, blocks.Select(b => b.StartIP).Distinct().Count());
				Assert.All(blocks, b => {
					Assert.True(b.StartIP >= baseIP && b.EndIP <= baseIP + (ulong)size);
					Assert.True(b.EndIP > b.StartIP);
				});

				if ((result & BlockGraphScanResult.Truncated) != 0) {
					Assert.NotNull(scanner.Checkpoint.Regions[0].TruncatedOffsets);
					Assert.NotEmpty(scanner.Checkpoint.Regions[0].TruncatedOffsets!);
				}
			}
		}

		[Fact]
		void Random_multi_region_graphs_match_reference() {
			var rng = new Random(2024);
			for (int iteration = 0; iteration < 20; iteration++) {
				int regionCount = rng.Next(1, 4);
				var regions = new List<CodeRegion>();
				var entries = new List<ulong>();
				ulong nextBase = 0x10000;
				for (int r = 0; r < regionCount; r++) {
					int size = rng.Next(24, 160);
					var blob = new byte[size];
					int pos = 0;
					while (pos < size) {
						var op = Ops64[rng.Next(Ops64.Length)];
						if (pos + op.Bytes.Length > size)
							break;
						Array.Copy(op.Bytes, 0, blob, pos, op.Bytes.Length);
						pos += op.Bytes.Length;
					}
					while (pos < size)
						blob[pos++] = (byte)rng.Next(256);
					regions.Add(new CodeRegion(blob, nextBase));
					entries.Add(nextBase);
					if (rng.Next(2) == 0)
						entries.Add(nextBase + (ulong)rng.Next(size));
					// Leave a gap so regions are genuinely non-contiguous.
					nextBase += (ulong)size + (ulong)rng.Next(16, 256);
				}

				var blocks = new List<BlockInfo>();
				var calls = new List<CallInfo>();
				var scanner = new BlockGraphScanner(regions, entries, 64, blocks.Add, calls.Add);
				scanner.Scan();
				var manifest = ReferenceScanner.Run(regions, entries, 64);
				Assert.Equal(manifest.Blocks.Count, blocks.Count);
				Assert.Equal(manifest.Calls.Count, calls.Count);
				var actual = blocks.ToDictionary(b => b.StartIP);
				foreach (var refBlock in manifest.Blocks) {
					Assert.True(actual.TryGetValue(refBlock.StartIP, out var blk));
					Assert.Equal(refBlock.EndIP, blk!.EndIP);
					Assert.Equal(refBlock.EndKind, blk.EndKind);
					Assert.Equal(refBlock.DirectTarget, blk.DirectTarget);
					Assert.Equal(refBlock.DirectTargetIsExternal, blk.DirectTargetIsExternal);
					Assert.Equal(refBlock.FallThrough, blk.FallThrough);
					Assert.Equal(refBlock.FallThroughIsExternal, blk.FallThroughIsExternal);
				}
			}
		}
	}
}
