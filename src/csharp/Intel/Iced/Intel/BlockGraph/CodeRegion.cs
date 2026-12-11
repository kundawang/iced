// SPDX-License-Identifier: MIT
// Copyright (C) 2018-present iced project and contributors

#if DECODER
using System;

namespace Iced.Intel.BlockGraph {
	/// <summary>
	/// One contiguous, byte-addressed code region. A block graph scan can span multiple
	/// non-contiguous regions; targets that don't fall inside any region are reported as
	/// external edges instead of being decoded.
	/// </summary>
	public readonly struct CodeRegion : IEquatable<CodeRegion> {
		/// <summary>Base IP of the first byte of <see cref="Data"/></summary>
		public readonly ulong BaseIP;
		/// <summary>Code bytes of this region</summary>
		public readonly byte[] Data;
		/// <summary>Number of bytes in <see cref="Data"/></summary>
		public int Length => Data.Length;
		/// <summary>One-past-the-end IP of this region</summary>
		public ulong EndIP => BaseIP + (ulong)Data.Length;

		/// <summary>
		/// Constructor
		/// </summary>
		/// <param name="data">Code bytes (the reference is stored, the array is not copied)</param>
		/// <param name="baseIP">Base IP of the first byte of <paramref name="data"/></param>
		public CodeRegion(byte[] data, ulong baseIP) {
			if (data is null)
				ThrowHelper.ThrowArgumentNullException_data();
			if (data.Length == 0)
				ThrowHelper.ThrowArgumentOutOfRangeException_length();
			BaseIP = baseIP;
			Data = data;
		}

		/// <summary>
		/// Checks whether <paramref name="ip"/> belongs to this region
		/// </summary>
		/// <param name="ip">IP to test</param>
		/// <returns></returns>
		public readonly bool Contains(ulong ip) => ip >= BaseIP && ip < EndIP;

		/// <summary>
		/// Converts an IP into a byte offset inside <see cref="Data"/>
		/// </summary>
		/// <param name="ip">IP inside this region</param>
		/// <returns></returns>
		public readonly int GetOffset(ulong ip) {
			if (!Contains(ip))
				ThrowHelper.ThrowArgumentOutOfRangeException_value();
			return (int)(ip - BaseIP);
		}

		/// <summary>
		/// Converts a byte offset inside <see cref="Data"/> to an IP
		/// </summary>
		/// <param name="offset">Byte offset inside <see cref="Data"/></param>
		/// <returns></returns>
		public readonly ulong GetIP(int offset) {
			if ((uint)offset >= (uint)Data.Length)
				ThrowHelper.ThrowArgumentOutOfRangeException_value();
			return BaseIP + (ulong)offset;
		}

		/// <inheritdoc/>
		public readonly bool Equals(CodeRegion other) => BaseIP == other.BaseIP && Data == other.Data;
		/// <inheritdoc/>
		public override readonly bool Equals(object? obj) => obj is CodeRegion other && Equals(other);
		/// <inheritdoc/>
		public override readonly int GetHashCode() => BaseIP.GetHashCode() ^ Data.Length.GetHashCode();
	}
}
#endif
