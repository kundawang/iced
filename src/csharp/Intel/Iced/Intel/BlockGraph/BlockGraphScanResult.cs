// SPDX-License-Identifier: MIT
// Copyright (C) 2018-present icedland and contributors

#if DECODER && INSTR_INFO
using System;

namespace Iced.Intel.BlockGraph {
	/// <summary>Result of a <see cref="BlockGraphScanner.Scan(System.Threading.CancellationToken)"/> invocation</summary>
	[Flags]
	public enum BlockGraphScanResult : byte {
		/// <summary>All reachable blocks in all regions were scanned; nothing is pending</summary>
		Completed = 0,
		/// <summary>The scan was cancelled through the cancellation token. It can be resumed from the checkpoint.</summary>
		Cancelled = 1,
		/// <summary>
		/// At least one instruction could not be decoded because its region ended mid-instruction
		/// (<see cref="DecoderError.NoMoreBytes"/>). After extending the region data, call
		/// <see cref="BlockGraphScanner.RetryTruncated"/> and resume from the checkpoint.
		/// </summary>
		Truncated = 2,
	}
}
#endif
