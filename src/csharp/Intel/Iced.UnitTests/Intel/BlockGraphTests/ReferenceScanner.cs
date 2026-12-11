// SPDX-License-Identifier: MIT
// Copyright (C) 2018-present iced project and contributors

using System;
using System.Collections.Generic;
using Iced.Intel;
using Iced.Intel.BlockGraph;

#nullable enable
namespace Iced.UnitTests.Intel.BlockGraphTests {
	/// <summary>
	/// Independent oracle: a second, deliberately simple block-graph builder written directly
	/// against the decoder (queue + Dictionary, no shared code with BlockGraphScanner). The
	/// acceptance tests require the production scanner's output to match this manifest exactly.
	/// </summary>
	static class ReferenceScanner {
		public sealed class RefBlock {
			public ulong StartIP;
			public ulong EndIP;
			public BlockEndKind EndKind;
			public ulong? DirectTarget;
			public bool DirectTargetIsExternal;
			public ulong? FallThrough;
			public bool FallThroughIsExternal;
			public DecoderError Error;
			public int RegionIndex;
		}

		public sealed class RefCall {
			public ulong CallIP;
			public ulong ReturnIP;
			public ulong TargetIP;
			public bool TargetIsExternal;
			public int RegionIndex;
		}

		public sealed class Manifest {
			public readonly List<RefBlock> Blocks = new List<RefBlock>();
			public readonly List<RefCall> Calls = new List<RefCall>();
			public readonly List<ulong> TruncatedStarts = new List<ulong>();
		}

		public static Manifest Run(IList<CodeRegion> regions, IEnumerable<ulong> entryIPs, int bitness,
			DecoderOptions options = DecoderOptions.None) {
			var manifest = new Manifest();
			var sorted = new CodeRegion[regions.Count];
			for (int i = 0; i < regions.Count; i++)
				sorted[i] = regions[i];
			Array.Sort(sorted, (a, b) => a.BaseIP.CompareTo(b.BaseIP));

			var done = new HashSet<ulong>();
			var pending = new Queue<ulong>();
			var seen = new HashSet<ulong>();
			foreach (var ip in entryIPs) {
				if (seen.Add(ip))
					pending.Enqueue(ip);
			}

			while (pending.Count != 0) {
				ulong startIP = pending.Dequeue();
				if (!done.Add(startIP))
					continue;
				int ri = FindRegion(sorted, startIP);
				if (ri < 0)
					continue;
				var region = sorted[ri];
				var reader = new ByteArrayCodeReader(region.Data);
				var decoder = Decoder.Create(bitness, reader, region.BaseIP, options);
				ulong offset = startIP - region.BaseIP;

				var block = new RefBlock { StartIP = startIP, RegionIndex = ri };
				ulong curIP;
				Instruction instr;
				bool truncated = false;
				for (;;) {
					if (offset >= (ulong)region.Length) {
						block.EndKind = BlockEndKind.RegionEnd;
						block.EndIP = region.EndIP;
						block.FallThrough = region.EndIP;
						block.FallThroughIsExternal = FindRegion(sorted, region.EndIP) < 0;
						break;
					}
					reader.Position = (int)offset;
					decoder.IP = region.BaseIP + offset;
					decoder.Decode(out instr);
					curIP = region.BaseIP + offset;
					offset += (ulong)instr.Length;

					if (instr.IsInvalid) {
						if (decoder.LastError == DecoderError.NoMoreBytes) {
							// Matches the production scanner: transient truncation is surfaced only
							// through TruncatedStarts, never as an emitted block.
							manifest.TruncatedStarts.Add(startIP);
							truncated = true;
							break;
						}
						block.EndKind = BlockEndKind.Error;
						block.EndIP = curIP + (ulong)instr.Length;
						block.Error = decoder.LastError;
						break;
					}

					switch (instr.FlowControl) {
					case FlowControl.Next:
					case FlowControl.IndirectCall:
						break;
					case FlowControl.Call:
						if (TryNearTarget(instr, out ulong callTarget)) {
							bool external = FindRegion(sorted, callTarget) < 0;
							manifest.Calls.Add(new RefCall {
								CallIP = curIP, ReturnIP = instr.NextIP, TargetIP = callTarget,
								TargetIsExternal = external, RegionIndex = ri,
							});
							if (!external)
								Enqueue(pending, seen, callTarget);
						}
						break;
					case FlowControl.ConditionalBranch:
						block.EndKind = BlockEndKind.ConditionalBranch;
						block.EndIP = instr.NextIP;
						block.DirectTarget = instr.NearBranchTarget;
						block.DirectTargetIsExternal = FindRegion(sorted, instr.NearBranchTarget) < 0;
						block.FallThrough = instr.NextIP;
						block.FallThroughIsExternal = FindRegion(sorted, instr.NextIP) < 0;
						EnqueueIfKnown(sorted, pending, seen, instr.NearBranchTarget);
						EnqueueIfKnown(sorted, pending, seen, instr.NextIP);
						goto doneBlock;
					case FlowControl.XbeginXabortXend:
						if (instr.Mnemonic == Mnemonic.Xbegin) {
							block.EndKind = BlockEndKind.ConditionalBranch;
							block.EndIP = instr.NextIP;
							block.DirectTarget = instr.NearBranchTarget;
							block.DirectTargetIsExternal = FindRegion(sorted, instr.NearBranchTarget) < 0;
							block.FallThrough = instr.NextIP;
							block.FallThroughIsExternal = FindRegion(sorted, instr.NextIP) < 0;
							EnqueueIfKnown(sorted, pending, seen, instr.NearBranchTarget);
							EnqueueIfKnown(sorted, pending, seen, instr.NextIP);
							goto doneBlock;
						}
						break;
					case FlowControl.UnconditionalBranch:
						if (TryNearTarget(instr, out ulong jmpTarget)) {
							block.EndKind = BlockEndKind.UnconditionalBranch;
							block.EndIP = instr.NextIP;
							block.DirectTarget = jmpTarget;
							block.DirectTargetIsExternal = FindRegion(sorted, jmpTarget) < 0;
							EnqueueIfKnown(sorted, pending, seen, jmpTarget);
						}
						else
							block.EndKind = BlockEndKind.IndirectBranch;
						goto doneBlock;
					case FlowControl.IndirectBranch:
						block.EndKind = BlockEndKind.IndirectBranch;
						block.EndIP = instr.NextIP;
						goto doneBlock;
					case FlowControl.Return:
						block.EndKind = BlockEndKind.Return;
						block.EndIP = instr.NextIP;
						goto doneBlock;
					case FlowControl.Interrupt:
						block.EndKind = BlockEndKind.Interrupt;
						block.EndIP = instr.NextIP;
						goto doneBlock;
					case FlowControl.Exception:
						block.EndKind = BlockEndKind.Exception;
						block.EndIP = instr.NextIP;
						goto doneBlock;
					default:
						block.EndKind = BlockEndKind.RegionEnd;
						block.EndIP = instr.NextIP;
						goto doneBlock;
					}
				}
			doneBlock:
				if (!truncated)
					manifest.Blocks.Add(block);
			}
			return manifest;
		}

		static void EnqueueIfKnown(CodeRegion[] regions, Queue<ulong> pending, HashSet<ulong> seen, ulong ip) {
			if (FindRegion(regions, ip) >= 0)
				Enqueue(pending, seen, ip);
		}

		static void Enqueue(Queue<ulong> pending, HashSet<ulong> seen, ulong ip) {
			if (seen.Add(ip))
				pending.Enqueue(ip);
		}

		static int FindRegion(CodeRegion[] regions, ulong ip) {
			for (int i = 0; i < regions.Length; i++) {
				if (regions[i].Contains(ip))
					return i;
			}
			return -1;
		}

		static bool TryNearTarget(Instruction instruction, out ulong target) {
			var kind = instruction.Op0Kind;
			if (kind == OpKind.NearBranch16 || kind == OpKind.NearBranch32 || kind == OpKind.NearBranch64) {
				target = instruction.NearBranchTarget;
				return true;
			}
			target = 0;
			return false;
		}
	}
}
