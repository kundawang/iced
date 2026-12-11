// SPDX-License-Identifier: MIT
// Copyright (C) 2018-present iced project and contributors

#if DECODER && INSTR_INFO
using System;

namespace Iced.Intel.BlockGraph {
	/// <summary>How a basic block ends</summary>
	public enum BlockEndKind : byte {
		/// <summary>
		/// The block runs into the end of its region. Its only successor (if any) is the IP
		/// immediately after the last decoded instruction, which may be outside the region.
		/// </summary>
		RegionEnd = 0,
		/// <summary>
		/// The last instruction is an unconditional direct branch (<c>JMP</c> near/far direct).
		/// Its only successor is the direct target.
		/// </summary>
		UnconditionalBranch = 1,
		/// <summary>
		/// The last instruction is an indirect branch. No static successor exists.
		/// </summary>
		IndirectBranch = 2,
		/// <summary>
		/// The last instruction is a conditional branch (<c>Jcc</c>, <c>LOOP</c>, <c>JRCXZ</c>,
		/// <c>XBEGIN</c> …). Its successors are the fall-through IP and the direct target.
		/// </summary>
		ConditionalBranch = 3,
		/// <summary>The last instruction is a return (<c>RET</c>, <c>IRET</c>, <c>SYSRET</c> …). No static successor exists.</summary>
		Return = 4,
		/// <summary>
		/// The last instruction is an interrupt (<c>INT</c>, <c>INT3</c>, <c>INT1</c> …). No static
		/// successor exists; the OS vector is not known statically.
		/// </summary>
		Interrupt = 5,
		/// <summary>
		/// The last instruction is invalid (<see cref="Instruction.IsInvalid"/>).
		/// <see cref="BlockInfo.Error"/> describes the decoder error. No static successor exists.
		/// </summary>
		Error = 6,
		/// <summary>
		/// The last instruction decodes successfully but always raises a runtime exception
		/// (<c>UD0</c>/<c>UD1</c>/<c>UD2</c>, <see cref="FlowControl.Exception"/>). No static
		/// successor exists; <see cref="BlockInfo.Error"/> is <see cref="DecoderError.None"/>.
		/// </summary>
		Exception = 7,
	}

	/// <summary>
	/// One basic block discovered by a <see cref="BlockGraphScanner"/>. Blocks are reported
	/// exactly once; the same start IP is never reported twice, even across cancellation,
	/// truncation and checkpoint resume.
	/// </summary>
	public readonly struct BlockInfo {
		/// <summary>Index of the region containing this block (see <see cref="BlockGraphScanner.Regions"/>)</summary>
		public readonly int RegionIndex;
		/// <summary>IP of the first instruction of the block</summary>
		public readonly ulong StartIP;
		/// <summary>IP one byte past the last instruction of the block</summary>
		public readonly ulong EndIP;
		/// <summary>How the block ends</summary>
		public readonly BlockEndKind EndKind;
		/// <summary>
		/// Direct branch target IP, or <see langword="null"/> when the block has no direct target.
		/// Check <see cref="DirectTargetIsExternal"/> to know whether it points outside every region.
		/// </summary>
		public readonly ulong? DirectTarget;
		/// <summary><see langword="true"/> if <see cref="DirectTarget"/> is outside all known regions</summary>
		public readonly bool DirectTargetIsExternal;
		/// <summary>
		/// Fall-through IP of the last instruction, or <see langword="null"/> when the block has no
		/// fall-through edge. Check <see cref="FallThroughIsExternal"/> to know whether it points
		/// outside every region.
		/// </summary>
		public readonly ulong? FallThrough;
		/// <summary><see langword="true"/> if <see cref="FallThrough"/> is outside all known regions</summary>
		public readonly bool FallThroughIsExternal;
		/// <summary>Decoder error of the last instruction, or <see cref="DecoderError.None"/></summary>
		public readonly DecoderError Error;

		internal BlockInfo(int regionIndex, ulong startIP, ulong endIP, BlockEndKind endKind,
			ulong? directTarget, bool directTargetIsExternal, ulong? fallThrough, bool fallThroughIsExternal,
			DecoderError error) {
			RegionIndex = regionIndex;
			StartIP = startIP;
			EndIP = endIP;
			EndKind = endKind;
			DirectTarget = directTarget;
			DirectTargetIsExternal = directTargetIsExternal;
			FallThrough = fallThrough;
			FallThroughIsExternal = fallThroughIsExternal;
			Error = error;
		}

		/// <summary>Number of bytes covered by this block</summary>
		public int Length => (int)(EndIP - StartIP);
	}

	/// <summary>
	/// Reports a direct <c>CALL</c> edge discovered while scanning. Calls do not terminate a
	/// block: scanning continues at the fall-through IP, while the call target is enqueued as
	/// a new block start when it lies inside a region.
	/// </summary>
	public readonly struct CallInfo {
		/// <summary>Index of the region containing the call instruction</summary>
		public readonly int RegionIndex;
		/// <summary>IP of the call instruction</summary>
		public readonly ulong CallIP;
		/// <summary>IP of the instruction following the call</summary>
		public readonly ulong ReturnIP;
		/// <summary>Direct call target IP</summary>
		public readonly ulong TargetIP;
		/// <summary><see langword="true"/> if <see cref="TargetIP"/> is outside all known regions</summary>
		public readonly bool TargetIsExternal;

		internal CallInfo(int regionIndex, ulong callIP, ulong returnIP, ulong targetIP, bool targetIsExternal) {
			RegionIndex = regionIndex;
			CallIP = callIP;
			ReturnIP = returnIP;
			TargetIP = targetIP;
			TargetIsExternal = targetIsExternal;
		}
	}
}
#endif
