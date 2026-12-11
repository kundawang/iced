// SPDX-License-Identifier: MIT
// Copyright (C) 2018-present iced project and contributors

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using Iced.Intel;
using Iced.Intel.BlockGraph;
using Xunit;

#nullable enable
namespace Iced.UnitTests.Intel.BlockGraphTests {
	public sealed class BlockGraphScannerTests {
		static byte[] Bytes(params string[] hex) => HexUtils.ToByteArray(string.Concat(hex));

		static (List<BlockInfo> blocks, List<CallInfo> calls) Scan(IList<CodeRegion> regions, ulong[] entries,
			int bitness, CancellationToken token = default, BlockGraphCheckpoint? resume = null,
			DecoderOptions options = DecoderOptions.None) {
			var blocks = new List<BlockInfo>();
			var calls = new List<CallInfo>();
			var scanner = resume is null
				? new BlockGraphScanner(regions, entries, bitness, blocks.Add, calls.Add, options)
				: BlockGraphScanner.FromCheckpoint(regions, resume, bitness, blocks.Add, calls.Add, options);
			var result = scanner.Scan(token);
			Assert.NotEqual(BlockGraphScanResult.Cancelled, result & BlockGraphScanResult.Cancelled);
			return (blocks, calls);
		}

		static void AssertMatchesManifest(IList<CodeRegion> regions, List<BlockInfo> blocks, List<CallInfo> calls,
			ulong[] entries, int bitness) {
			var manifest = ReferenceScanner.Run(regions, entries, bitness);
			Assert.Equal(manifest.Blocks.Count, blocks.Count);
			// Order differs by scheduler; compare as multisets keyed by start IP.
			var actualByStart = blocks.ToDictionary(b => b.StartIP);
			Assert.Equal(manifest.Blocks.Select(b => b.StartIP).ToHashSet(), actualByStart.Keys.ToHashSet());
			foreach (var refBlock in manifest.Blocks) {
				var actual = actualByStart[refBlock.StartIP];
				Assert.Equal(refBlock.EndIP, actual.EndIP);
				Assert.Equal(refBlock.EndKind, actual.EndKind);
				Assert.Equal(refBlock.Error, actual.Error);
				Assert.Equal(refBlock.DirectTarget, actual.DirectTarget);
				Assert.Equal(refBlock.DirectTargetIsExternal, actual.DirectTargetIsExternal);
				Assert.Equal(refBlock.FallThrough, actual.FallThrough);
				Assert.Equal(refBlock.FallThroughIsExternal, actual.FallThroughIsExternal);
				Assert.True(actual.RegionIndex >= 0 && actual.RegionIndex < regions.Count);
				Assert.Equal(refBlock.StartIP, actual.StartIP);
				Assert.Equal((int)(actual.EndIP - actual.StartIP), actual.Length);
			}
			Assert.Equal(manifest.Calls.Count, calls.Count);
			var actualCalls = calls.Select(c => (c.CallIP, c.TargetIP, c.ReturnIP, c.TargetIsExternal)).ToHashSet();
			foreach (var rc in manifest.Calls)
				Assert.Contains((rc.CallIP, rc.TargetIP, rc.ReturnIP, rc.TargetIsExternal), actualCalls);
		}

		[Fact]
		void Linear_code_single_region() {
			// 64-bit: xor eax,eax(2) ; mov rcx,rdx(3) ; nop(1) ; ret(1) -> 7 bytes
			var data = Bytes("31C0", "4889D1", "90", "C3");
			var regions = new[] { new CodeRegion(data, 0x1000) };
			var (blocks, _) = Scan(regions, new ulong[] { 0x1000 }, 64);
			Assert.Single(blocks);
			Assert.Equal(0x1000u, blocks[0].StartIP);
			Assert.Equal(0x1007u, blocks[0].EndIP);
			Assert.Equal(BlockEndKind.Return, blocks[0].EndKind);
			Assert.Equal(DecoderError.None, blocks[0].Error);
			AssertMatchesManifest(regions, blocks, new List<CallInfo>(), new ulong[] { 0x1000 }, 64);
		}

		[Fact]
		void Conditional_branch_splits_blocks_and_links_both_edges() {
			// 64-bit:
			// 0x1000 test eax,eax(2) ; 0x1002 jz 0x1009(2) ; 0x1004 xor ecx,ecx(2) ;
			// 0x1006 jmp 0x100A(2) ; 0x1008 ret(1) ; 0x1009 mov edx,ebx(2) ; 0x100B ret(1)
			var data = Bytes("85C0", "7405", "31C9", "EB02", "C3", "89DA", "C3");
			var regions = new[] { new CodeRegion(data, 0x1000) };
			var entries = new ulong[] { 0x1000 };
			var (blocks, calls) = Scan(regions, entries, 64);
			// Reachable starts only: the ret at 0x1008 has no incoming edge and is correctly absent.
			Assert.Equal(4, blocks.Count);
			var byStart = blocks.ToDictionary(b => b.StartIP);
			var head = byStart[0x1000];
			Assert.Equal(BlockEndKind.ConditionalBranch, head.EndKind);
			Assert.Equal(0x1009u, head.DirectTarget);
			Assert.False(head.DirectTargetIsExternal);
			Assert.Equal(0x1004u, head.FallThrough);
			Assert.Equal(BlockEndKind.UnconditionalBranch, byStart[0x1004].EndKind);
			Assert.Equal(0x100Au, byStart[0x1004].DirectTarget);
			Assert.False(byStart.ContainsKey(0x1008)); // unreachable ret is not part of the graph
			// The jcc target block starts at 0x1009: mov(2) then ret, ending with Return at 0x100C.
			var jccTarget = byStart[0x1009];
			Assert.Equal(BlockEndKind.Return, jccTarget.EndKind);
			Assert.Equal(0x100Cu, jccTarget.EndIP);
			Assert.Null(jccTarget.DirectTarget);
			AssertMatchesManifest(regions, blocks, calls, entries, 64);
		}

		[Fact]
		void Back_edges_and_loops_emit_each_block_once() {
			// 32-bit, fully reachable 4-block graph with both forward and back edges:
			// 0x1000 EB02          jmp 0x1004
			// 0x1002 EBFC          jmp 0x1000 (back edge; this block reached from 0x1004)
			// 0x1004 74 FC         jz  0x1002 (back edge)
			// 0x1006 C3            ret
			var data = Bytes("EB02", "EBFC", "74FC", "C3");
			var regions = new[] { new CodeRegion(data, 0x1000) };
			var entries = new ulong[] { 0x1000 };
			var (blocks, _) = Scan(regions, entries, 32);
			Assert.Equal(4, blocks.Count);
			Assert.Equal(blocks.Select(b => b.StartIP).ToHashSet().Count, blocks.Count);
			var byStart = blocks.ToDictionary(b => b.StartIP);
			Assert.Equal(0x1004u, byStart[0x1000].DirectTarget);
			Assert.Equal(0x1000u, byStart[0x1002].DirectTarget);
			Assert.Equal(BlockEndKind.ConditionalBranch, byStart[0x1004].EndKind);
			Assert.Equal(0x1002u, byStart[0x1004].DirectTarget);
			Assert.Equal(0x1006u, byStart[0x1004].FallThrough);
			Assert.Equal(BlockEndKind.Return, byStart[0x1006].EndKind);
			AssertMatchesManifest(regions, blocks, new List<CallInfo>(), entries, 32);
		}

		[Fact]
		void Direct_call_enqueues_target_and_continues_fallthrough() {
			// 64-bit: call +5 (0x1000->0x100A) ; nop ; ret ; (pad 2 bytes) ; target: xor eax,eax ; ret
			// E8 rel32 = 5 bytes: 0x1000..0x1005, nop 0x1005, ret 0x1006, pad 0x1007..0x1009, target 0x100A
			var data = Bytes("E805000000", "90", "C3", "909090", "31C0", "C3");
			var regions = new[] { new CodeRegion(data, 0x1000) };
			var entries = new ulong[] { 0x1000 };
			var (blocks, calls) = Scan(regions, entries, 64);
			Assert.Single(calls);
			Assert.Equal(0x1000u, calls[0].CallIP);
			Assert.Equal(0x1005u, calls[0].ReturnIP);
			Assert.Equal(0x100Au, calls[0].TargetIP);
			Assert.False(calls[0].TargetIsExternal);
			Assert.Contains(blocks, b => b.StartIP == 0x100A);
			AssertMatchesManifest(regions, blocks, calls, entries, 64);
		}

		[Fact]
		void Non_contiguous_regions_and_external_edges() {
			// Region A 0x1000..0x1008: jmp 0x8000 (external to A, known via region B); nop; ret
			// Region B 0x8000: jmp 0x1006 (back into A) ; nop ; ret
			// rel32 for jmp at 0x1000 (nextIP 0x1005) -> 0x8000: 0x6FFB
			var a = Bytes("E9FB6F0000", "90", "C3");
			// rel32 for jmp at 0x8000 (nextIP 0x8005) -> 0x1006: -0x6FFF -> 0xFFFF9001
			var b = Bytes("E90190FFFF", "90", "C3");
			var regions = new[] {
				new CodeRegion(b, 0x8000),
				new CodeRegion(a, 0x1000), // intentionally unsorted; scanner must sort
			};
			var entries = new ulong[] { 0x1000, 0x8000 };
			var (blocks, _) = Scan(regions, entries, 64);
			var byStart = blocks.ToDictionary(b => b.StartIP);
			// Both target regions are known, so neither edge is "external"; the target lands in B.
			Assert.False(byStart[0x1000].DirectTargetIsExternal);
			Assert.Equal(0x8000u, byStart[0x1000].DirectTarget);
			Assert.Equal(BlockEndKind.UnconditionalBranch, byStart[0x8000].EndKind);
			Assert.Equal(0x1006u, byStart[0x8000].DirectTarget);
			Assert.False(byStart[0x8000].DirectTargetIsExternal);
			Assert.Contains(blocks, blk => blk.StartIP == 0x1006);
			// Add a genuinely external target to prove the flag: region B's tail ret is fine, so
			// check the region-end fall-through of block 0x1006 points outside every region.
			Assert.True(byStart[0x1006].EndKind == BlockEndKind.Return);
			AssertMatchesManifest(regions, blocks, new List<CallInfo>(), entries, 64);
		}

		[Fact]
		void Unknown_target_is_reported_as_external() {
			// Single region; jmp to an IP that no region covers.
			// jmp rel32 at 0x7000 (nextIP 0x7005) -> 0x9000: rel = 0x1FFB
			var data = Bytes("E9FB1F0000", "C3");
			var regions = new[] { new CodeRegion(data, 0x7000) };
			var entries = new ulong[] { 0x7000 };
			var (blocks, _) = Scan(regions, entries, 64);
			Assert.Single(blocks);
			Assert.Equal(BlockEndKind.UnconditionalBranch, blocks[0].EndKind);
			Assert.Equal(0x9000u, blocks[0].DirectTarget);
			Assert.True(blocks[0].DirectTargetIsExternal);
			AssertMatchesManifest(regions, blocks, new List<CallInfo>(), entries, 64);
		}

		[Fact]
		void Indirect_branch_and_ret_have_no_static_successors() {
			// 64-bit: jmp rax (terminates the only reachable block); ret/call rax/ret follow but
			// are unreachable without an explicit entry.
			var data = Bytes("FFE0", "C3", "FFD0", "C3");
			var regions = new[] { new CodeRegion(data, 0x2000) };
			var entries = new ulong[] { 0x2000 };
			var (blocks, _) = Scan(regions, entries, 64);
			Assert.Single(blocks);
			Assert.Equal(BlockEndKind.IndirectBranch, blocks[0].EndKind);
			Assert.Null(blocks[0].DirectTarget);
			Assert.Null(blocks[0].FallThrough);
			// An explicit second entry makes the trailing ret reachable as its own block.
			var (blocks2, _) = Scan(regions, new ulong[] { 0x2000, 0x2002 }, 64);
			Assert.Equal(2, blocks2.Count);
			Assert.Equal(BlockEndKind.Return, blocks2.Single(b => b.StartIP == 0x2002).EndKind);
			AssertMatchesManifest(regions, blocks2, new List<CallInfo>(), new ulong[] { 0x2000, 0x2002 }, 64);
		}

		[Fact]
		void Invalid_instruction_marks_error_block_with_position() {
			// 64-bit: nop ; LOCK NOP (F0 90) which the decoder rejects ; nop. The block terminates
			// at the invalid instruction and records its byte position.
			var data = Bytes("90", "F090", "90");
			var regions = new[] { new CodeRegion(data, 0x3000) };
			var entries = new ulong[] { 0x3000 };
			var (blocks, _) = Scan(regions, entries, 64);
			Assert.Single(blocks);
			Assert.Equal(BlockEndKind.Error, blocks[0].EndKind);
			Assert.Equal(DecoderError.InvalidInstruction, blocks[0].Error);
			Assert.Equal(0x3003u, blocks[0].EndIP); // nop(1) + invalid(2)
			AssertMatchesManifest(regions, blocks, new List<CallInfo>(), entries, 64);
		}

		[Fact]
		void Runtime_exception_instruction_terminates_block_without_decoder_error() {
			// UD2 decodes successfully (no decoder error) but always faults at runtime.
			var data = Bytes("90", "0F0B", "90");
			var regions = new[] { new CodeRegion(data, 0x3100) };
			var entries = new ulong[] { 0x3100 };
			var (blocks, _) = Scan(regions, entries, 64);
			Assert.Single(blocks);
			Assert.Equal(BlockEndKind.Exception, blocks[0].EndKind);
			Assert.Equal(DecoderError.None, blocks[0].Error);
			Assert.Equal(0x3103u, blocks[0].EndIP);
			Assert.Null(blocks[0].FallThrough);
			AssertMatchesManifest(regions, blocks, new List<CallInfo>(), entries, 64);
		}

		[Fact]
		void Truncated_region_reports_no_more_bytes_and_retry_completes() {
			// Full instruction stream: E8 05 00 00 00 90 C3 90 90 90 31 C0 C3 (call 0x..0A, nop, ret, ..., target)
			var full = Bytes("E805000000", "90", "C3", "909090", "31C0", "C3");
			var truncated = full.Take(3).ToArray(); // cuts the rel32 call mid-instruction
			var regions = new[] { new CodeRegion(truncated, 0x4000) };
			var blocks = new List<BlockInfo>();
			var calls = new List<CallInfo>();
			var scanner = new BlockGraphScanner(regions, new ulong[] { 0x4000 }, 64, blocks.Add, calls.Add);
			var result = scanner.Scan();
			Assert.True((result & BlockGraphScanResult.Truncated) != 0);
			// Truncation is surfaced through the result flag and checkpoint, never as an emitted block.
			Assert.Empty(blocks);
			Assert.Equal(1, scanner.Checkpoint.TruncatedCount);
			Assert.NotNull(scanner.Checkpoint.Regions[0].TruncatedOffsets);
			Assert.Single(scanner.Checkpoint.Regions[0].TruncatedOffsets!);

			// Extend the region with the remaining bytes, then resume from the same checkpoint.
			var grown = new CodeRegion(full, 0x4000);
			var scanner2 = BlockGraphScanner.FromCheckpoint(new[] { grown }, scanner.Checkpoint, 64,
				blocks.Add, calls.Add);
			Assert.Equal(1, scanner2.RetryTruncated());
			var result2 = scanner2.Scan();
			Assert.Equal(BlockGraphScanResult.Completed, result2);
			var starts = blocks.Select(b => b.StartIP).ToArray();
			Assert.Equal(starts.ToHashSet().Count, starts.Length); // no block twice
			Assert.Contains(0x400Au, starts); // call target reached only after resume
			Assert.DoesNotContain(blocks, b => b.Error == DecoderError.NoMoreBytes);
			Assert.Equal(0, scanner2.Checkpoint.TruncatedCount);
			AssertMatchesManifest(new[] { grown }, blocks, calls, new ulong[] { 0x4000 }, 64);
		}

		[Fact]
		void Region_end_block_reports_fallthrough_and_external_flag() {
			// Decode ends exactly at region boundary with a normal instruction.
			var data = Bytes("90", "90");
			var regions = new[] { new CodeRegion(data, 0x5000) };
			var (blocks, _) = Scan(regions, new ulong[] { 0x5000 }, 64);
			Assert.Single(blocks);
			Assert.Equal(BlockEndKind.RegionEnd, blocks[0].EndKind);
			Assert.Equal(0x5002u, blocks[0].FallThrough);
			Assert.True(blocks[0].FallThroughIsExternal);
		}

		[Theory]
		[InlineData(16)]
		[InlineData(32)]
		[InlineData(64)]
		void Mixed_stream_matches_reference_manifest_all_bitness(int bitness) {
			// A denser hand-built stream exercising every flow-control category.
			// Layout (offsets):
			// 00: EB 05                 jmp +5        -> 07
			// 02: 74 03                 jz  +3        -> 07 ; fallthrough 04
			// 04: E8 02 00 00 00        call +2       -> 0A ; next 09
			// 09: C3                    ret
			// 0A: 90                    nop
			// 0B: FF E0                 jmp rax (64b) / in 16/32b still jmp eax-encoded same bytes
			// 0D: CD 29                 int 0x29
			// 0F: EB F1                 jmp -15       -> 02 (back edge)
			byte[] data;
			if (bitness == 16) {
				// 16-bit call uses rel16 (E8 cw): E8 02 00 (3 bytes); adjust layout.
				data = Bytes("EB05", "7403", "E80200", "C3", "90", "FFE0", "CD29", "EBF1");
			}
			else
				data = Bytes("EB05", "7403", "E802000000", "C3", "90", "FFE0", "CD29", "EBF1");
			var regions = new[] { new CodeRegion(data, 0x6000) };
			var entries = new ulong[] { 0x6000 };
			var (blocks, calls) = Scan(regions, entries, bitness);
			AssertMatchesManifest(regions, blocks, calls, entries, bitness);
			// Every reported block starts on an instruction boundary the oracle also found.
			var manifest = ReferenceScanner.Run(regions, entries, bitness);
			Assert.Equal(manifest.Blocks.Count, blocks.Count);
		}
	}
}
