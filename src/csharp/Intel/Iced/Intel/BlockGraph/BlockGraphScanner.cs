// SPDX-License-Identifier: MIT
// Copyright (C) 2018-present iced project and contributors

#if DECODER && INSTR_INFO
using System;
using System.Collections.Generic;
using System.Threading;

namespace Iced.Intel.BlockGraph {
	/// <summary>
	/// Builds a basic-block control flow graph over one or more non-contiguous code regions.
	/// <para>
	/// Bounded resources: per region the scanner keeps a packed 2-bit-per-byte state map
	/// (<see cref="BlockStateMap"/>) — exactly <c>length / 4</c> bytes, no per-block heap objects,
	/// no input-sized work queue. Scheduling is a linear sweep over that map, so memory stays
	/// constant in block density.
	/// </para>
	/// <para>
	/// Recoverable: every state transition lands in the map before a block is reported. A
	/// <see cref="BlockGraphCheckpoint"/> captures the full scheduling state; cancelling, switching
	/// regions or truncating data and then resuming never reports a block twice.
	/// </para>
	/// </summary>
	public sealed class BlockGraphScanner {
		// Cancellation is only polled at block boundaries normally; very long blocks get an extra poll.
		const int CancelCheckInterval = 64;

		static readonly ulong[] EmptyEntryIPs = new ulong[0];

		readonly CodeRegion[] regions;
		readonly ulong[] regionEnds;
		readonly int bitness;
		readonly DecoderOptions decoderOptions;
		readonly Action<BlockInfo>? blockCallback;
		readonly Action<CallInfo>? callCallback;
		readonly BlockGraphCheckpoint checkpoint;

		/// <summary>Regions this scanner was created with</summary>
		public IReadOnlyList<CodeRegion> Regions => regions;
		/// <summary>Decoder bitness (16, 32 or 64)</summary>
		public int Bitness => bitness;
		/// <summary>Live checkpoint of the scan progress</summary>
		public BlockGraphCheckpoint Checkpoint => checkpoint;
		/// <summary>Number of blocks reported so far</summary>
		public long BlockCount => checkpoint.BlocksEmitted;
		/// <summary>Number of direct call edges reported so far</summary>
		public long CallCount => checkpoint.CallsReported;

		/// <summary>
		/// Constructor
		/// </summary>
		/// <param name="regions">Non-contiguous code regions; they must not overlap and are scanned in IP order</param>
		/// <param name="entryIPs">Initial block start IPs; every entry must lie inside one of <paramref name="regions"/></param>
		/// <param name="bitness">Decoder bitness: 16, 32 or 64</param>
		/// <param name="blockCallback">Called once for every finished block, or <see langword="null"/> to discard output</param>
		/// <param name="callCallback">Called once for every direct near <c>CALL</c>, or <see langword="null"/></param>
		/// <param name="decoderOptions">Options forwarded to the underlying <see cref="Decoder"/></param>
		public BlockGraphScanner(IList<CodeRegion> regions, IEnumerable<ulong> entryIPs, int bitness,
			Action<BlockInfo>? blockCallback, Action<CallInfo>? callCallback = null,
			DecoderOptions decoderOptions = DecoderOptions.None)
			: this(regions, entryIPs, bitness, blockCallback, callCallback, decoderOptions, resumeCheckpoint: null) {
		}

		internal BlockGraphScanner(IList<CodeRegion> regions, IEnumerable<ulong> entryIPs, int bitness,
			Action<BlockInfo>? blockCallback, Action<CallInfo>? callCallback,
			DecoderOptions decoderOptions, BlockGraphCheckpoint? resumeCheckpoint) {
			if (regions is null)
				ThrowHelper.ThrowArgumentNullException_value();
			if (entryIPs is null)
				ThrowHelper.ThrowArgumentNullException_value();
			if (bitness != 16 && bitness != 32 && bitness != 64)
				ThrowHelper.ThrowArgumentOutOfRangeException_value();
			if (regions.Count == 0)
				ThrowHelper.ThrowArgumentOutOfRangeException_value();

			this.regions = new CodeRegion[regions.Count];
			for (int i = 0; i < regions.Count; i++)
				this.regions[i] = regions[i];
			Array.Sort(this.regions, (a, b) => a.BaseIP.CompareTo(b.BaseIP));
			regionEnds = new ulong[this.regions.Length];
			for (int i = 0; i < this.regions.Length; i++) {
				regionEnds[i] = this.regions[i].EndIP;
				if (i > 0 && regionEnds[i - 1] > this.regions[i].BaseIP)
					ThrowHelper.ThrowArgumentOutOfRangeException_value(); // overlapping regions
			}

			this.bitness = bitness;
			this.decoderOptions = decoderOptions;
			this.blockCallback = blockCallback;
			this.callCallback = callCallback;

			if (resumeCheckpoint is null) {
				var states = new BlockGraphCheckpoint.RegionState[this.regions.Length];
				for (int i = 0; i < states.Length; i++)
					states[i] = new BlockGraphCheckpoint.RegionState(this.regions[i].Length);
				checkpoint = new BlockGraphCheckpoint(states);
				foreach (ulong entryIP in entryIPs) {
					int ri = FindRegionIndex(entryIP);
					if (ri < 0)
						ThrowHelper.ThrowArgumentOutOfRangeException_value();
					int offset = this.regions[ri].GetOffset(entryIP);
					if (BlockStateMap.Get(states[ri].Map, offset) == BlockStateMap.Undiscovered)
						BlockStateMap.Set(states[ri].Map, offset, BlockStateMap.Pending);
				}
			}
			else {
				if (resumeCheckpoint.Regions.Length != this.regions.Length)
					ThrowHelper.ThrowArgumentOutOfRangeException_value();
				for (int i = 0; i < this.regions.Length; i++) {
					int expectedWords = (int)(((uint)this.regions[i].Length + 15u) / 16u);
					if (resumeCheckpoint.Regions[i].Map.Length != expectedWords)
						ThrowHelper.ThrowArgumentOutOfRangeException_value();
				}
				checkpoint = resumeCheckpoint;
			}
		}

		/// <summary>
		/// Creates a scanner resuming from <paramref name="checkpoint"/>. Region count and lengths
		/// must match those of the scanner that wrote the checkpoint; entry IPs are taken from the
		/// checkpoint and need not be supplied again.
		/// </summary>
		public static BlockGraphScanner FromCheckpoint(IList<CodeRegion> regions, BlockGraphCheckpoint checkpoint,
			int bitness, Action<BlockInfo>? blockCallback, Action<CallInfo>? callCallback = null,
			DecoderOptions decoderOptions = DecoderOptions.None) =>
			new BlockGraphScanner(regions, EmptyEntryIPs, bitness, blockCallback, callCallback,
				decoderOptions, checkpoint);

		/// <summary>
		/// Runs the scan until every reachable block has been reported, the token is cancelled or a
		/// truncated instruction is hit. Repeated calls resume from the live checkpoint and never
		/// report a block twice.
		/// </summary>
		/// <param name="cancellationToken">Cancellation token; cancellation is observed at block boundaries</param>
		/// <returns>Flags describing why the scan stopped</returns>
		public BlockGraphScanResult Scan(CancellationToken cancellationToken = default) {
			var result = BlockGraphScanResult.Completed;
			// Rounds are needed because a region may receive new pending starts from a region
			// scanned later (cross-region back edges). Each enqueue flips the target region's
			// Drained flag back to false. No block is ever re-decoded: finished starts stay Done.
			bool anyWork;
			do {
				anyWork = false;
				for (int ri = 0; ri < regions.Length; ri++) {
					var state = checkpoint.Regions[ri];
					if (state.Drained)
						continue;
					checkpoint.CurrentRegion = ri;
					var region = regions[ri];
					var reader = new ByteArrayCodeReader(region.Data);
					var decoder = Decoder.Create(bitness, reader, region.BaseIP, decoderOptions);
					var instruction = new Instruction();
					bool didWork = false;

					while (true) {
						if (cancellationToken.IsCancellationRequested) {
							state.SweepCursor = (uint)Math.Min(state.SweepCursor, (uint)region.Length);
							return result | BlockGraphScanResult.Cancelled;
						}
						int blockStart = BlockStateMap.FindPending(state.Map, region.Length, (int)state.SweepCursor);
						if (blockStart == region.Length) {
							blockStart = BlockStateMap.FindPending(state.Map, region.Length, 0);
							if (blockStart == region.Length)
								break;
						}
						// Keep the cursor at the pending block start: if cancelled mid-block, the start is
						// still Pending and the whole block gets redone on resume, exactly once.
						state.SweepCursor = (uint)blockStart;
						didWork = true;

						ScanBlock(ri, region, state, reader, decoder, ref instruction, blockStart, ref result,
							cancellationToken);
					}
					// Region currently has no reachable pending work; a later region's edges can
					// re-open it via EnqueueTarget().
					state.SweepCursor = (uint)region.Length;
					state.Drained = true;
					anyWork |= didWork;
				}
			} while (anyWork);
			checkpoint.CurrentRegion = regions.Length;
			return result;
		}

		void ScanBlock(int regionIndex, CodeRegion region, BlockGraphCheckpoint.RegionState state,
			ByteArrayCodeReader reader, Decoder decoder, ref Instruction instruction, int blockStart,
			ref BlockGraphScanResult result, CancellationToken cancellationToken) {
			int length = region.Length;
			ulong startIP = region.GetIP(blockStart);
			int offset = blockStart;
			ulong? directTarget = null;
			bool directExternal = false;
			ulong? fallThrough = null;
			bool fallThroughExternal = false;
			BlockEndKind endKind = BlockEndKind.RegionEnd;
			DecoderError error = DecoderError.None;
			int instructionsDecoded = 0;

			while (true) {
				if (offset >= length) {
					endKind = BlockEndKind.RegionEnd;
					ulong edgeIP = region.EndIP;
					fallThrough = edgeIP;
					fallThroughExternal = FindRegionIndex(edgeIP) < 0;
					break;
				}
				if ((instructionsDecoded & (CancelCheckInterval - 1)) == 0 && instructionsDecoded != 0 &&
					cancellationToken.IsCancellationRequested) {
					// Block stays Pending; Scan() re-enters it on resume.
					state.SweepCursor = (uint)blockStart;
					return;
				}

				reader.Position = offset;
				decoder.IP = region.BaseIP + (ulong)offset;
				decoder.Decode(out instruction);
				instructionsDecoded++;
				ulong instrIP = region.BaseIP + (ulong)offset;
				offset += instruction.Length;
				ulong nextIP = instruction.NextIP;

				if (instruction.IsInvalid) {
					error = decoder.LastError;
					endKind = BlockEndKind.Error;
					// Keep the block's byte range at the invalid instruction.
					offset = (int)(instrIP - region.BaseIP) + instruction.Length;
					if (error == DecoderError.NoMoreBytes) {
						// Transient truncation: remember the block start but do not emit a BlockInfo,
						// so every start IP is reported exactly once over the scanner's lifetime.
						// RetryTruncated() flips it back to Pending after the region has grown.
						result |= BlockGraphScanResult.Truncated;
						BlockStateMap.Set(state.Map, blockStart, BlockStateMap.Error);
						(state.TruncatedOffsets ??= new List<int>()).Add(blockStart);
						checkpoint.TruncatedBlocks++;
						return;
					}
					checkpoint.ErrorBlocks++;
					BlockStateMap.Set(state.Map, blockStart, BlockStateMap.Error);
					EmitBlock(regionIndex, startIP, region.BaseIP + (ulong)offset, endKind,
						null, false, null, false, error);
					return;
				}

				switch (instruction.FlowControl) {
				case FlowControl.Next:
				case FlowControl.IndirectCall:
					continue;

				case FlowControl.Call:
					if (TryGetNearTarget(instruction, out ulong callTarget)) {
						bool callExternal = !EnqueueTarget(callTarget);
						callCallback?.Invoke(new CallInfo(regionIndex, instrIP, nextIP, callTarget, callExternal));
						checkpoint.CallsReported++;
					}
					continue;

				case FlowControl.ConditionalBranch:
					endKind = BlockEndKind.ConditionalBranch;
					directTarget = instruction.NearBranchTarget;
					directExternal = !EnqueueTarget(directTarget.GetValueOrDefault());
					fallThrough = nextIP;
					fallThroughExternal = !EnqueueTarget(nextIP);
					break;

				case FlowControl.XbeginXabortXend:
					if (instruction.Mnemonic == Mnemonic.Xbegin) {
						endKind = BlockEndKind.ConditionalBranch;
						directTarget = instruction.NearBranchTarget;
						directExternal = !EnqueueTarget(directTarget.GetValueOrDefault());
						fallThrough = nextIP;
						fallThroughExternal = !EnqueueTarget(nextIP);
						break;
					}
					continue;

				case FlowControl.UnconditionalBranch:
					if (TryGetNearTarget(instruction, out ulong jmpTarget)) {
						endKind = BlockEndKind.UnconditionalBranch;
						directTarget = jmpTarget;
						directExternal = !EnqueueTarget(jmpTarget);
					}
					else {
						// Far direct/other branch: target lives in another segment and cannot be
						// resolved inside the flat regions; treat it as an external terminal edge.
						endKind = BlockEndKind.IndirectBranch;
					}
					break;

				case FlowControl.IndirectBranch:
					endKind = BlockEndKind.IndirectBranch;
					break;

				case FlowControl.Return:
					endKind = BlockEndKind.Return;
					break;

				case FlowControl.Interrupt:
					endKind = BlockEndKind.Interrupt;
					break;

				case FlowControl.Exception:
					// UD0/UD1/UD2 etc.: valid encodings, but execution always faults, so the
					// block terminates here without a static successor.
					endKind = BlockEndKind.Exception;
					break;

				default:
					endKind = BlockEndKind.RegionEnd;
					break;
				}
				break;
			}

			BlockStateMap.Set(state.Map, blockStart, BlockStateMap.Done);
			EmitBlock(regionIndex, startIP, region.BaseIP + (ulong)offset, endKind,
				directTarget, directExternal, fallThrough, fallThroughExternal, DecoderError.None);
		}

		void EmitBlock(int regionIndex, ulong startIP, ulong endIP, BlockEndKind endKind,
			ulong? directTarget, bool directExternal, ulong? fallThrough, bool fallThroughExternal,
			DecoderError error) {
			checkpoint.BlocksEmitted++;
			blockCallback?.Invoke(new BlockInfo(regionIndex, startIP, endIP, endKind,
				directTarget, directExternal, fallThrough, fallThroughExternal, error));
		}

		/// <summary>
		/// Marks target IPs of instructions that previously failed with
		/// <see cref="DecoderError.NoMoreBytes"/> as pending again after their regions have been
		/// extended with more bytes. Permanent <see cref="DecoderError.InvalidInstruction"/> blocks
		/// stay finished. Call <see cref="Scan(CancellationToken)"/> afterwards to resume.
		/// </summary>
		/// <returns>Number of truncated block starts re-queued</returns>
		public int RetryTruncated() {
			int retried = 0;
			for (int ri = 0; ri < regions.Length; ri++) {
				var state = checkpoint.Regions[ri];
				var trunc = state.TruncatedOffsets;
				if (trunc is null)
					continue;
				foreach (int offset in trunc) {
					if (BlockStateMap.Get(state.Map, offset) == BlockStateMap.Error) {
						BlockStateMap.Set(state.Map, offset, BlockStateMap.Pending);
						retried++;
					}
				}
				trunc.Clear();
			}
			checkpoint.TruncatedBlocks = 0;
			// Re-open every region: the grown bytes may also have made previously external edges reachable.
			if (retried != 0) {
				for (int ri = 0; ri < regions.Length; ri++)
					checkpoint.Regions[ri].Drained = false;
				checkpoint.CurrentRegion = 0;
			}
			return retried;
		}

		// Returns true when the target was enqueued inside a region, false when it is external.
		bool EnqueueTarget(ulong ip) {
			int ri = FindRegionIndex(ip);
			if (ri < 0)
				return false;
			var state = checkpoint.Regions[ri];
			int offset = regions[ri].GetOffset(ip);
			if (BlockStateMap.Get(state.Map, offset) == BlockStateMap.Undiscovered) {
				BlockStateMap.Set(state.Map, offset, BlockStateMap.Pending);
				// Re-open a region that was already swept so the next scheduling round visits it.
				state.Drained = false;
			}
			return true;
		}

		int FindRegionIndex(ulong ip) {
			// Binary search on sorted BaseIP values.
			int lo = 0, hi = regions.Length - 1;
			while (lo <= hi) {
				int mid = lo + ((hi - lo) >> 1);
				ulong baseIP = regions[mid].BaseIP;
				if (ip < baseIP)
					hi = mid - 1;
				else if (ip >= regionEnds[mid])
					lo = mid + 1;
				else
					return mid;
			}
			return -1;
		}

		static bool TryGetNearTarget(Instruction instruction, out ulong target) {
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
#endif
